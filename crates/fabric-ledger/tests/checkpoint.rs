//! Balance checkpoints: who has to sign one, what one may state, and when the records that it covers are reclaimed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ed25519_dalek::SigningKey;
use fabric_ledger::{FabricLedger, LedgerPolicy, Reclaimed};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{
    BALANCE_CHECKPOINT_AAD, BALANCE_CHECKPOINT_CONTENT_TYPE, BalanceCheckpoint, CoseSignEnvelope,
    ResourceUsage, StorageSettlementReceipt, TierPerfWeight, USAGE_RECEIPT_AAD, UsageReceipt,
};
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::lease::{Digest32, RootRefRecord};
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{FabricError, FabricResult, UsageLedger};

const NOW: BootTime = BootTime::from_millis(1_000_000);

struct Fixture {
    ledger: FabricLedger,
    alice: HostId,
    bob: HostId,
    voters: [HostId; 3],
    keys: BTreeMap<HostId, SigningKey>,
}

fn fixture() -> Fixture {
    fixture_of(FabricLedger::new(LedgerPolicy::default()))
}

/// The hosts, known to `ledger`.
fn fixture_of(ledger: FabricLedger) -> Fixture {
    let mut keys = BTreeMap::new();
    let mut host = |seed: u8| {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let id = HostId(key.verifying_key().to_bytes());
        ledger.register_host_signer(id, key.clone()).unwrap();
        ledger.set_owner_principal(id, format!("owner-{seed}")).unwrap();
        keys.insert(id, key);
        id
    };
    let (alice, bob, voters) = (host(1), host(2), [host(3), host(4), host(5)]);
    ledger.set_checkpoint_quorum(voters.into(), 2).unwrap();
    Fixture { ledger, alice, bob, voters, keys }
}

fn first_receipt(provider: HostId, workload: u8, units: u64) -> UsageReceipt {
    UsageReceipt {
        provider_host_id: provider,
        workload_id: [workload; 16],
        receipt_seq: UsageReceipt::FIRST_SEQ,
        prev_receipt_hash: UsageReceipt::CHAIN_START,
        window_start_boot: BootTime::from_millis(1_000),
        window_end_boot: BootTime::from_millis(2_000),
        runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).unwrap(),
        artifact_root: Digest32([3; 32]),
        oci_manifest_digest: None,
        fabric_kernel_digest: None,
        provider_owner_principal: None,
        consumer_charging_chain: Vec::new(),
        pool_scope: None,
        trace_id: None,
        resource_vector: vec![
            ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, units, TierPerfWeight::ONE).unwrap(),
        ],
    }
}

fn next(receipt: &UsageReceipt) -> UsageReceipt {
    UsageReceipt {
        receipt_seq: receipt.receipt_seq + 1,
        prev_receipt_hash: receipt.chain_hash().unwrap(),
        ..receipt.clone()
    }
}

/// A root that pins `roots`, whose reclamation barrier passed long before [`NOW`].
fn root_ref(roots: Vec<Digest32>) -> RootRefRecord {
    RootRefRecord {
        root_id: [1; 16],
        cas_root: Digest32([2; 32]),
        gc_epoch: 10,
        g_commit: 9,
        g_cleared: 8,
        write_epoch: 1,
        folded_roots: roots,
        storage_roll_epoch: 1,
        active_rolled_c1_signed: true,
        barrier_cleared: true,
        amnesia_until_boot: BootTime::from_millis(1),
    }
}

impl Fixture {
    /// `provider` earns `units` of the other host with the receipt `receipt`, whose owners are filled in.
    async fn admit(&self, receipt: &UsageReceipt) -> FabricResult<()> {
        let consumer = if receipt.provider_host_id == self.alice { self.bob } else { self.alice };
        let envelope = self.ledger.counter_sign_receipt(receipt, consumer).await?;
        self.ledger.record_window_receipt(envelope).await
    }

    /// `count` receipts of one chain. Returns the last.
    async fn admit_chain(&self, provider: HostId, workload: u8, units: u64, count: u64) -> UsageReceipt {
        let mut receipt = self.owned(first_receipt(provider, workload, units));
        self.admit(&receipt).await.unwrap();
        for _ in 1..count {
            receipt = next(&receipt);
            self.admit(&receipt).await.unwrap();
        }
        receipt
    }

    fn owned(&self, receipt: UsageReceipt) -> UsageReceipt {
        let owner = |host: HostId| PrincipalId(if host == self.alice { "owner-1" } else { "owner-2" }.into());
        let consumer = if receipt.provider_host_id == self.alice { self.bob } else { self.alice };
        UsageReceipt {
            provider_owner_principal: Some(owner(receipt.provider_host_id)),
            consumer_charging_chain: vec![owner(consumer)],
            ..receipt
        }
    }

    async fn settle(&self, storer: HostId, owner: HostId, id: u8, epoch: u64, byte_hours: u64) {
        let settlement = StorageSettlementReceipt {
            settlement_id: [id; 16],
            storer_host_id: storer,
            owner_host_id: owner,
            byte_hours,
            pos_challenge_epoch: epoch,
        };
        self.ledger.settle_storage_byte_hours(settlement).await.unwrap();
    }

    fn proposal(&self) -> BalanceCheckpoint {
        self.ledger.next_balance_checkpoint(self.alice, self.bob).unwrap()
    }

    fn sign(&self, checkpoint: &BalanceCheckpoint, signers: &[HostId], aad: &[u8]) -> CoseSignEnvelope {
        let signers: Vec<_> = signers.iter().map(|id| (*id, &self.keys[id])).collect();
        let payload = minicbor::to_vec(checkpoint).unwrap();
        CoseSignEnvelope::sign_ed25519_multi(&signers, Some(BALANCE_CHECKPOINT_CONTENT_TYPE), payload, aad)
            .unwrap()
    }

    async fn commit(&self, checkpoint: &BalanceCheckpoint) -> FabricResult<()> {
        let envelope = self.sign(checkpoint, &[self.alice, self.bob], BALANCE_CHECKPOINT_AAD);
        self.ledger.commit_balance_checkpoint(envelope).await
    }

    async fn balance(&self) -> i64 {
        self.ledger.query_balance(self.alice, self.bob).await.unwrap()
    }

    /// The records that are left and what reclaiming with every newest checkpoint pinned removes of them.
    fn reclaim(&self) -> (usize, usize) {
        let roots = root_ref(self.ledger.checkpoint_roots().unwrap());
        let Reclaimed { records, .. } = self.ledger.reclaim_checkpointed(&roots, NOW).unwrap();
        (self.ledger.verify_wal_chain().unwrap(), records)
    }
}

#[tokio::test]
async fn a_checkpoint_leaves_the_balance_and_lets_its_receipts_be_reclaimed() {
    let f = fixture();
    let last = f.admit_chain(f.alice, 7, 100, 4).await;
    f.admit_chain(f.bob, 8, 30, 2).await;
    f.settle(f.bob, f.alice, 1, 5, 40).await;
    let checkpoint = f.proposal();
    assert_eq!((checkpoint.creditor_host, checkpoint.net_balance_units), (f.alice, 300));
    f.commit(&checkpoint).await.unwrap();
    assert_eq!(f.balance().await, 300);
    assert_eq!(f.ledger.verify_wal_chain().unwrap(), 8);

    assert_eq!(f.reclaim(), (1, 7));
    assert_eq!(f.balance().await, 300);
    let stored: CoseSignEnvelope =
        minicbor::decode(&f.ledger.wal_records().unwrap()[0].signed_envelope_cbor).unwrap();
    assert_eq!(minicbor::decode::<BalanceCheckpoint>(&stored.payload).unwrap(), checkpoint);

    // The chain goes on where it was, and nothing of it is taken twice.
    assert!(matches!(f.admit(&last).await, Err(FabricError::AlreadyExists(_))));
    f.admit(&next(&last)).await.unwrap();
    assert_eq!(f.balance().await, 400);
    assert_eq!(f.ledger.verify_wal_chain().unwrap(), 2);
}

#[tokio::test]
async fn the_log_stays_as_small_however_much_was_metered() {
    let f = fixture();
    let mut receipt = f.admit_chain(f.alice, 7, 10, 1).await;
    let mut sizes = BTreeSet::new();
    for _ in 0..5 {
        for _ in 0..20 {
            receipt = next(&receipt);
            f.admit(&receipt).await.unwrap();
        }
        f.commit(&f.proposal()).await.unwrap();
        f.reclaim();
        let log = f.ledger.wal_records().unwrap();
        sizes.insert((log.len(), log[0].signed_envelope_cbor.len() / 100));
    }
    assert_eq!(sizes.len(), 1, "{sizes:?}");
    assert_eq!(f.balance().await, 1_010);
}

#[tokio::test]
async fn a_checkpoint_needs_both_hosts_or_a_quorum() {
    let f = fixture();
    f.admit_chain(f.alice, 7, 100, 2).await;
    let checkpoint = f.proposal();
    let [v0, v1, _] = f.voters;
    for signers in [vec![f.alice], vec![f.bob], vec![v0], vec![v0, v0], vec![f.alice, v0], vec![f.bob, v1]] {
        let envelope = f.sign(&checkpoint, &signers, BALANCE_CHECKPOINT_AAD);
        assert!(f.ledger.commit_balance_checkpoint(envelope).await.is_err(), "{signers:?}");
    }
    let other_domain = f.sign(&checkpoint, &[f.alice, f.bob], USAGE_RECEIPT_AAD);
    assert!(f.ledger.commit_balance_checkpoint(other_domain).await.is_err());
    let mut altered = f.sign(&checkpoint, &[f.alice, f.bob], BALANCE_CHECKPOINT_AAD);
    altered.payload = minicbor::to_vec(BalanceCheckpoint { k_factor: 5, ..checkpoint.clone() }).unwrap();
    assert!(f.ledger.commit_balance_checkpoint(altered).await.is_err());
    assert_eq!(f.ledger.checkpoint_roots().unwrap(), []);
    assert_eq!(f.reclaim(), (2, 0));

    // The consumer no longer answers, and the voters sign for it.
    let by_quorum = f.sign(&checkpoint, &[v0, v1], BALANCE_CHECKPOINT_AAD);
    f.ledger.commit_balance_checkpoint(by_quorum).await.unwrap();
    assert_eq!((f.balance().await, f.reclaim()), (200, (1, 2)));
}

#[test]
fn a_quorum_is_a_majority() {
    let f = fixture();
    for (voters, t_quorum) in [(3, 1), (3, 4), (3, 0), (0, 0)] {
        let voters = f.voters[..voters].iter().copied().collect();
        assert!(f.ledger.set_checkpoint_quorum(voters, t_quorum).is_err());
    }
}

#[tokio::test]
async fn a_checkpoint_that_does_not_follow_from_the_records_is_refused() {
    let f = fixture();
    f.admit_chain(f.alice, 7, 100, 3).await;
    f.settle(f.alice, f.bob, 1, 5, 40).await;
    f.commit(&f.proposal()).await.unwrap();
    f.admit_chain(f.alice, 8, 10, 2).await;
    f.settle(f.alice, f.bob, 2, 6, 1).await;
    let good = f.proposal();
    assert_eq!(good.net_balance_units, 361);

    type Alter = fn(&mut BalanceCheckpoint);
    let alter: [(&str, Alter); 16] = [
        ("a smaller balance", |c| c.net_balance_units -= 1),
        ("a larger balance", |c| c.net_balance_units += 1),
        ("a negative balance", |c| c.net_balance_units *= -1),
        ("the hosts exchanged", |c| std::mem::swap(&mut c.creditor_host, &mut c.debtor_host)),
        ("one host twice", |c| c.debtor_host = c.creditor_host),
        ("an earlier epoch", |c| c.checkpoint_epoch -= 1),
        ("a later epoch", |c| c.checkpoint_epoch += 1),
        ("another predecessor", |c| c.prev_checkpoint_hash.0[0] ^= 1),
        ("a chain left out", |c| c.covered_chains = c.covered_chains.split_off(1)),
        ("a chain twice", |c| c.covered_chains.insert(0, c.covered_chains[0].clone())),
        ("another receipt", |c| c.covered_chains[1].receipt_hash.0[0] ^= 1),
        ("a receipt that is not here", |c| c.covered_chains[1].receipt_seq += 1),
        ("a settlement left out", |c| c.covered_settlements.clear()),
        ("a settlement that is not here", |c| c.covered_settlements[0].pos_challenge_epoch += 1),
        ("a credit limit that is passed", |c| c.max_bilateral_credit = 360),
        ("a debit limit that is passed", |c| (c.max_debit, c.k_factor) = (180, 2)),
    ];
    for (what, alter) in alter {
        let mut altered = good.clone();
        alter(&mut altered);
        assert!(f.commit(&altered).await.is_err(), "{what}");
        assert_eq!(f.ledger.verify_wal_chain().unwrap(), 8, "{what}");
        assert_eq!((f.balance().await, f.proposal()), (361, good.clone()), "{what}");
    }
    f.commit(&good).await.unwrap();
    assert!(f.commit(&good).await.is_err(), "a replay");
}

/// Receipts are signed while the checkpoint is on its way, so it covers those before it alone.
#[tokio::test]
async fn receipts_that_came_after_the_proposal_stay() {
    let f = fixture();
    let last = f.admit_chain(f.alice, 7, 100, 2).await;
    let checkpoint = f.proposal();
    f.admit(&next(&last)).await.unwrap();
    f.commit(&checkpoint).await.unwrap();
    assert_eq!((f.balance().await, f.reclaim()), (300, (2, 2)));
    let following = f.proposal();
    assert_eq!((following.net_balance_units, following.covered_chains[0].receipt_seq), (300, 3));
    f.commit(&following).await.unwrap();
    assert_eq!((f.balance().await, f.reclaim()), (300, (1, 2)));
}

#[tokio::test]
async fn nothing_is_reclaimed_before_a_root_pins_the_checkpoint_and_the_barrier_passed() {
    let f = fixture();
    f.admit_chain(f.alice, 7, 100, 3).await;
    f.commit(&f.proposal()).await.unwrap();
    let pins = root_ref(f.ledger.checkpoint_roots().unwrap());
    let unmet = [
        RootRefRecord { folded_roots: vec![Digest32([9; 32])], ..pins.clone() },
        RootRefRecord { barrier_cleared: false, ..pins.clone() },
        RootRefRecord { g_cleared: 9, ..pins.clone() },
        RootRefRecord { amnesia_until_boot: NOW.saturating_add_ms(1), ..pins.clone() },
    ];
    for root in unmet {
        assert_eq!(f.ledger.reclaim_checkpointed(&root, NOW).unwrap(), Reclaimed::default(), "{root:?}");
        assert_eq!(f.ledger.verify_wal_chain().unwrap(), 4);
    }

    // The next checkpoint is committed and not pinned yet, so what it covers stays, the pinned one included.
    f.admit_chain(f.alice, 8, 1, 2).await;
    f.commit(&f.proposal()).await.unwrap();
    assert_eq!(f.ledger.reclaim_checkpointed(&pins, NOW).unwrap().records, 3);
    assert_eq!(f.ledger.verify_wal_chain().unwrap(), 4);
    assert_eq!(f.reclaim(), (1, 3));
    assert_eq!(f.reclaim(), (1, 0));
}

#[tokio::test]
async fn hosts_that_are_not_checkpointed_do_not_hold_back_the_others() {
    let f = fixture();
    let [carol, ..] = f.voters;
    f.settle(carol, f.bob, 9, 1, 5).await;
    f.admit_chain(f.alice, 7, 100, 2).await;
    f.settle(carol, f.bob, 10, 2, 5).await;
    f.commit(&f.proposal()).await.unwrap();
    assert_eq!(f.reclaim(), (3, 2));
    assert_eq!(f.ledger.query_balance(carol, f.bob).await.unwrap(), 10);
}

/// The ledger whose log is in `dir`, as after a restart.
fn opened(dir: &Path) -> Fixture {
    fixture_of(FabricLedger::open(LedgerPolicy::default(), dir).unwrap())
}

#[tokio::test]
async fn a_restart_changes_nothing_at_any_step_of_a_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = opened(dir.path());
    let mut checkpoints = Vec::new();
    let mut last = f.admit_chain(f.alice, 7, 100, 3).await;
    for round in 1..=3_u8 {
        for step in 0..5 {
            let audited = f.ledger.audit_log().unwrap();
            let unchanged = (f.ledger.wal_records().unwrap(), f.ledger.verify_wal_chain().unwrap());
            let proposal = f.proposal();
            let newest = f.ledger.newest_checkpoint(f.alice, f.bob).unwrap();
            f = opened(dir.path());
            assert_eq!((f.ledger.wal_records().unwrap(), f.ledger.verify_wal_chain().unwrap()), unchanged);
            assert!(f.ledger.audit_log().unwrap().iter().all(|entry| audited.contains(entry)));
            assert_eq!((f.proposal(), f.ledger.newest_checkpoint(f.alice, f.bob).unwrap()), (proposal, newest));
            match step {
                0 => {
                    f.settle(f.bob, f.alice, round, u64::from(round), 100).await;
                    let waived = (f.alice, f.bob, [round; 16], BootTime::from_millis(1));
                    f.ledger.record_preempted_requeue_waiver(waived.0, waived.1, waived.2, waived.3).unwrap();
                }
                1 => {
                    f.commit(&f.proposal()).await.unwrap();
                    checkpoints.push(f.ledger.checkpoint_roots().unwrap());
                }
                2 => {
                    // The checkpoint does not cover this one.
                    last = next(&last);
                    f.admit(&last).await.unwrap();
                }
                3 => assert_eq!(f.reclaim().0, 2),
                4 => {
                    assert!(matches!(f.admit(&last).await, Err(FabricError::AlreadyExists(_))));
                    let head = f.ledger.newest_receipt(f.alice, last.workload_id).unwrap();
                    assert_eq!(head, Some((last.receipt_seq, last.chain_hash().unwrap())));
                    let settled_before = StorageSettlementReceipt {
                        settlement_id: [round; 16],
                        storer_host_id: f.bob,
                        owner_host_id: f.alice,
                        byte_hours: 100,
                        pos_challenge_epoch: u64::from(round),
                    };
                    f.ledger.settle_storage_byte_hours(settled_before).await.unwrap_err();
                    last = next(&last);
                    f.admit(&last).await.unwrap();
                }
                _ => unreachable!(),
            }
        }
        // Two receipts and one settlement the other way.
        assert_eq!(f.balance().await, 300 + 100 * i64::from(round));
    }
    checkpoints.dedup();
    assert_eq!(checkpoints.len(), 3);
}

#[tokio::test]
async fn a_restart_keeps_a_chain_whose_receipts_were_all_reclaimed() {
    let dir = tempfile::tempdir().unwrap();
    let f = opened(dir.path());
    let last = f.admit_chain(f.alice, 7, 100, 2).await;
    f.commit(&f.proposal()).await.unwrap();
    assert_eq!(f.reclaim(), (1, 2));

    let f = opened(dir.path());
    let head = f.ledger.newest_receipt(f.alice, last.workload_id).unwrap();
    assert_eq!(head, Some((last.receipt_seq, last.chain_hash().unwrap())));
    assert!(matches!(f.admit(&last).await, Err(FabricError::AlreadyExists(_))));
    f.admit(&next(&last)).await.unwrap();
}

/// Each host has a ledger of its own, and the two agree on one envelope.
#[tokio::test]
async fn two_ledgers_commit_the_same_checkpoint() {
    let [ours, theirs] = [fixture(), fixture()];
    for f in [&ours, &theirs] {
        f.admit_chain(f.alice, 7, 100, 2).await;
    }
    let (alice, bob) = (ours.alice, ours.bob);
    let proposed = ours.ledger.sign_balance_checkpoint(&ours.proposal(), &[alice]).unwrap();
    for (proposer, signer) in [(bob, alice), (alice, ours.voters[0])] {
        theirs.ledger.counter_sign_checkpoint(proposer, proposed.clone(), signer).unwrap_err();
    }
    let signed = theirs.ledger.counter_sign_checkpoint(alice, proposed, bob).unwrap();
    for f in [&ours, &theirs] {
        assert!(f.ledger.has_uncovered(alice, bob).unwrap() && !f.ledger.has_reclaimable(bob, alice).unwrap());
        f.ledger.commit_balance_checkpoint(signed.clone()).await.unwrap();
        assert!(!f.ledger.has_uncovered(alice, bob).unwrap() && f.ledger.has_reclaimable(bob, alice).unwrap());
        assert_eq!(f.ledger.checkpoint_peers(bob).unwrap(), [alice]);
    }
    let [a, b] = [&ours, &theirs].map(|f| f.ledger.newest_checkpoint(alice, bob).unwrap());
    assert_eq!(a, b);
    assert_eq!(a.unwrap().1, signed);

    // A receipt that only one of them has cannot be in the next one.
    ours.admit_chain(alice, 8, 100, 1).await;
    let proposed = ours.ledger.sign_balance_checkpoint(&ours.proposal(), &[alice]).unwrap();
    theirs.ledger.counter_sign_checkpoint(alice, proposed, bob).unwrap_err();
}

#[tokio::test]
async fn a_ledger_signs_only_what_its_records_give() {
    let f = fixture();
    f.admit_chain(f.alice, 7, 100, 2).await;
    let good = f.proposal();
    let inflated = BalanceCheckpoint { net_balance_units: 201, ..good.clone() };
    assert!(f.ledger.sign_balance_checkpoint(&inflated, &[f.alice, f.bob]).is_err());
    let envelope = f.ledger.sign_balance_checkpoint(&good, &[f.alice, f.bob]).unwrap();
    f.ledger.commit_balance_checkpoint(envelope).await.unwrap();
}
