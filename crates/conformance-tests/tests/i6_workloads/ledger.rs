//! What a consumer that leaves can cost a provider, and the compaction of the ledger when a part of it fails.

use std::collections::BTreeMap;

use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_ledger::windows::{MeteredWorkload, MeteringOrder, ReceiptWindows};
use fabric_ledger::{FabricLedger, LedgerPolicy, Reclaimed};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{
    BALANCE_CHECKPOINT_AAD, BALANCE_CHECKPOINT_CONTENT_TYPE, BalanceCheckpoint, CoseSignEnvelope, ResourceUsage,
    TierPerfWeight, USAGE_RECEIPT_AAD, USAGE_RECEIPT_CONTENT_TYPE, UsageReceipt,
};
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::lease::{Digest32, RootRefRecord};
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{FabricResult, UsageLedger};

const NOW: BootTime = BootTime::from_millis(1_000_000);

/// The hosts of the fleet, each with a ledger and only its own key.
const ALICE: usize = 0;
const BOB: usize = 1;
const VOTERS: [usize; 3] = [2, 3, 4];
const EVERYONE: [usize; 5] = [ALICE, BOB, 2, 3, 4];
const ALL_BUT_BOB: [usize; 4] = [ALICE, 2, 3, 4];

struct Host {
    id: HostId,
    key: SigningKey,
    ledger: FabricLedger,
    /// What Bob owes Alice by the receipts that this host was given, counted without the ledger.
    owed: i64,
}

struct Fleet {
    hosts: Vec<Host>,
    /// The last receipt of Alice, and that of Bob.
    chains: BTreeMap<usize, UsageReceipt>,
    /// Records that were given to Alice.
    recorded: usize,
    reclaimed: usize,
}

fn owner(host: usize) -> PrincipalId {
    PrincipalId(format!("owner-{host}"))
}

fn fleet() -> Fleet {
    let keys: Vec<_> = (1..=5u8).map(|seed| SigningKey::from_bytes(&[seed; 32])).collect();
    let ids: Vec<_> = keys.iter().map(|key| HostId(key.verifying_key().to_bytes())).collect();
    let hosts = keys.iter().zip(&ids).map(|(key, id)| {
        let ledger = FabricLedger::new(LedgerPolicy::default());
        ledger.register_host_signer(*id, key.clone()).unwrap();
        for (host, other) in ids.iter().enumerate() {
            if other != id {
                ledger.register_host_verifier(*other, VerifyingKey::from_bytes(&other.0).unwrap(), None).unwrap();
            }
            ledger.set_owner_principal(*other, owner(host).0).unwrap();
        }
        ledger.set_checkpoint_quorum(VOTERS.iter().map(|voter| ids[*voter]).collect(), 2).unwrap();
        Host { id: *id, key: key.clone(), ledger, owed: 0 }
    });
    Fleet { hosts: hosts.collect(), chains: BTreeMap::new(), recorded: 0, reclaimed: 0 }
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

impl Fleet {
    /// The next receipt of `provider`, signed by both hosts. No ledger has it yet.
    fn receipt(&mut self, provider: usize, units: u64) -> CoseSignEnvelope {
        let consumer = ALICE + BOB - provider;
        let (receipt_seq, prev_receipt_hash) = self.chains.get(&provider).map_or(
            (UsageReceipt::FIRST_SEQ, UsageReceipt::CHAIN_START),
            |last| (last.receipt_seq + 1, last.chain_hash().unwrap()),
        );
        let usage = ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, units, TierPerfWeight::ONE).unwrap();
        let receipt = UsageReceipt {
            provider_host_id: self.hosts[provider].id,
            workload_id: [7; 16],
            receipt_seq,
            prev_receipt_hash,
            window_start_boot: BootTime::from_millis(1_000),
            window_end_boot: BootTime::from_millis(2_000),
            runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).unwrap(),
            artifact_root: Digest32([3; 32]),
            oci_manifest_digest: None,
            fabric_kernel_digest: None,
            provider_owner_principal: Some(owner(provider)),
            consumer_charging_chain: vec![owner(consumer)],
            pool_scope: None,
            trace_id: None,
            resource_vector: vec![usage],
        };
        let payload = minicbor::to_vec(&receipt).unwrap();
        self.chains.insert(provider, receipt);
        let signer = &self.hosts[provider];
        let mut envelope = CoseSignEnvelope::sign_ed25519_multi(
            &[(signer.id, &signer.key)],
            Some(USAGE_RECEIPT_CONTENT_TYPE),
            payload,
            USAGE_RECEIPT_AAD,
        )
        .unwrap();
        let counter_signer = &self.hosts[consumer];
        envelope.add_ed25519_signature((counter_signer.id, &counter_signer.key), USAGE_RECEIPT_AAD).unwrap();
        envelope
    }

    async fn deliver(&mut self, envelope: &CoseSignEnvelope, to: &[usize]) {
        let receipt: UsageReceipt = minicbor::decode(&envelope.payload).unwrap();
        let units = i64::try_from(receipt.total_units().unwrap()).unwrap();
        let towards_alice = if receipt.provider_host_id == self.hosts[ALICE].id { units } else { -units };
        for host in to {
            self.hosts[*host].ledger.record_window_receipt(envelope.clone()).await.unwrap();
            self.hosts[*host].owed += towards_alice;
        }
        self.recorded += usize::from(to.contains(&ALICE));
        self.check().await;
    }

    async fn earn(&mut self, provider: usize, units: u64) {
        let envelope = self.receipt(provider, units);
        self.deliver(&envelope, &EVERYONE).await;
    }

    fn proposal(&self) -> BalanceCheckpoint {
        self.hosts[ALICE].ledger.next_balance_checkpoint(self.hosts[ALICE].id, self.hosts[BOB].id).unwrap()
    }

    /// Have each of `signers` sign with its own ledger, which it does only if its records agree.
    fn sign(&self, checkpoint: &BalanceCheckpoint, signers: &[usize]) -> FabricResult<CoseSignEnvelope> {
        let by = |host: &usize| {
            let host = &self.hosts[*host];
            host.ledger.sign_balance_checkpoint(checkpoint, &[host.id])
        };
        let mut envelope = by(&signers[0])?;
        for signer in &signers[1..] {
            envelope.signatures.extend(by(signer)?.signatures);
        }
        Ok(envelope)
    }

    async fn commit(&mut self, envelope: &CoseSignEnvelope, at: &[usize]) {
        for host in at {
            self.hosts[*host].ledger.commit_balance_checkpoint(envelope.clone()).await.unwrap();
        }
        self.recorded += usize::from(at.contains(&ALICE));
        self.check().await;
    }

    async fn refused(&self, envelope: &CoseSignEnvelope, at: &[usize]) {
        for host in at {
            let ledger = &self.hosts[*host].ledger;
            let before = ledger.wal_records().unwrap().len();
            assert!(ledger.commit_balance_checkpoint(envelope.clone()).await.is_err(), "by host {host}");
            assert_eq!(ledger.wal_records().unwrap().len(), before, "at host {host}");
        }
        self.check().await;
    }

    /// Reclaim at every host with `root_ref`. Returns how many records Alice gave back.
    async fn reclaim(&mut self, root_ref: &RootRefRecord) -> usize {
        let mut at_alice = 0;
        for (index, host) in self.hosts.iter().enumerate() {
            let Reclaimed { records, .. } = host.ledger.reclaim_checkpointed(root_ref, NOW).unwrap();
            if index == ALICE {
                at_alice = records;
            }
        }
        self.reclaimed += at_alice;
        self.check().await;
        at_alice
    }

    /// A round in which nothing fails. Every ledger is then its last checkpoint and nothing else.
    async fn settle(&mut self) {
        self.earn(ALICE, 100).await;
        self.earn(BOB, 30).await;
        let envelope = self.sign(&self.proposal(), &[ALICE, BOB]).unwrap();
        self.commit(&envelope, &EVERYONE).await;
        let roots = self.roots(ALICE);
        for host in EVERYONE {
            assert_eq!(self.roots(host), roots, "of host {host}");
        }
        self.reclaim(&root_ref(roots)).await;
        for (index, host) in self.hosts.iter().enumerate() {
            assert_eq!(host.ledger.wal_records().unwrap().len(), 1, "at host {index}");
            assert_eq!(host.owed, self.hosts[ALICE].owed, "at host {index}");
        }
        assert_eq!(self.recorded - self.reclaimed, 1);
    }

    fn roots(&self, host: usize) -> Vec<Digest32> {
        self.hosts[host].ledger.checkpoint_roots().unwrap()
    }

    /// What holds at every moment: no ledger forgets or invents a unit, and every link of its log can be checked.
    async fn check(&self) {
        let (alice, bob) = (self.hosts[ALICE].id, self.hosts[BOB].id);
        for (index, host) in self.hosts.iter().enumerate() {
            assert_eq!(host.ledger.query_balance(alice, bob).await.unwrap(), host.owed, "at host {index}");
            host.ledger.verify_wal_chain().unwrap();
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Fault {
    /// A receipt does not reach the consumer.
    ReceiptLost,
    /// The consumer signs a checkpoint and does not hear that it was committed.
    CommitLost,
    /// The consumer is gone, and so is all but one voter for a while.
    ConsumerGone,
    /// The provider states more than it is owed.
    Inflated,
    /// Bytes of the envelope change on the way.
    Corrupted,
    /// A receipt is signed while the checkpoint is on its way.
    ReceiptMeanwhile,
    /// The `RootRef` that would pin the checkpoint is not written before the next one is committed.
    FoldLost,
    /// A host reclaims with a root from before the checkpoint, and with one whose barrier has not passed.
    OldRoot,
    /// The commit and the reclaim both arrive again.
    Repeated,
}

const FAULTS: [Fault; 9] = [
    Fault::ReceiptLost,
    Fault::CommitLost,
    Fault::ConsumerGone,
    Fault::Inflated,
    Fault::Corrupted,
    Fault::ReceiptMeanwhile,
    Fault::FoldLost,
    Fault::OldRoot,
    Fault::Repeated,
];

impl Fleet {
    async fn inject(&mut self, fault: Fault) {
        self.earn(ALICE, 100).await;
        match fault {
            Fault::ReceiptLost => {
                let lost = self.receipt(ALICE, 50);
                self.deliver(&lost, &ALL_BUT_BOB).await;
                let checkpoint = self.proposal();
                assert!(self.sign(&checkpoint, &[ALICE, BOB]).is_err());
                self.deliver(&lost, &[BOB]).await;
                let envelope = self.sign(&checkpoint, &[ALICE, BOB]).unwrap();
                self.commit(&envelope, &EVERYONE).await;
            }
            Fault::CommitLost => {
                let first = self.sign(&self.proposal(), &[ALICE, BOB]).unwrap();
                self.commit(&first, &ALL_BUT_BOB).await;
                self.earn(ALICE, 10).await;
                let next = self.proposal();
                assert!(self.sign(&next, &[ALICE, BOB]).is_err());
                self.commit(&first, &[BOB]).await;
                let next = self.sign(&next, &[ALICE, BOB]).unwrap();
                self.commit(&next, &EVERYONE).await;
            }
            Fault::ConsumerGone => {
                let checkpoint = self.proposal();
                for signers in [&[ALICE][..], &[ALICE, VOTERS[0]], &[VOTERS[0]], &[VOTERS[0], VOTERS[0]]] {
                    let envelope = self.sign(&checkpoint, signers).unwrap();
                    self.refused(&envelope, &ALL_BUT_BOB).await;
                }
                let by_quorum = self.sign(&checkpoint, &VOTERS[1..]).unwrap();
                self.commit(&by_quorum, &ALL_BUT_BOB).await;
                // The consumer comes back and takes what was agreed without it.
                self.commit(&by_quorum, &[BOB]).await;
            }
            Fault::Inflated => {
                let honest = self.proposal();
                let inflated = BalanceCheckpoint { net_balance_units: honest.net_balance_units + 1, ..honest };
                assert!(self.sign(&inflated, &[ALICE]).is_err() && self.sign(&inflated, &[BOB]).is_err());
                // Even with the keys of both, which no ledger gives it.
                let signers = [ALICE, BOB].map(|host| (self.hosts[host].id, &self.hosts[host].key));
                let payload = minicbor::to_vec(&inflated).unwrap();
                let content = Some(BALANCE_CHECKPOINT_CONTENT_TYPE);
                let envelope =
                    CoseSignEnvelope::sign_ed25519_multi(&signers, content, payload, BALANCE_CHECKPOINT_AAD).unwrap();
                self.refused(&envelope, &EVERYONE).await;
            }
            Fault::Corrupted => {
                let good = self.sign(&self.proposal(), &[ALICE, BOB]).unwrap();
                for byte in 0..good.payload.len() {
                    let mut altered = good.clone();
                    altered.payload[byte] ^= 1;
                    self.refused(&altered, &[ALICE]).await;
                }
                for signature in 0..good.signatures.len() {
                    let mut altered = good.clone();
                    altered.signatures[signature].signature[0] ^= 1;
                    self.refused(&altered, &EVERYONE).await;
                }
                self.commit(&good, &EVERYONE).await;
            }
            Fault::ReceiptMeanwhile => {
                let envelope = self.sign(&self.proposal(), &[ALICE, BOB]).unwrap();
                self.earn(ALICE, 20).await;
                self.commit(&envelope, &EVERYONE).await;
                let roots = root_ref(self.roots(ALICE));
                self.reclaim(&roots).await;
                // The checkpoint, and the receipt that it does not cover.
                assert_eq!(self.recorded - self.reclaimed, 2);
            }
            Fault::FoldLost => {
                for _ in 0..3 {
                    let envelope = self.sign(&self.proposal(), &[ALICE, BOB]).unwrap();
                    self.commit(&envelope, &EVERYONE).await;
                    self.earn(BOB, 5).await;
                }
                let roots = root_ref(self.roots(ALICE));
                assert!(self.reclaim(&roots).await > 3);
            }
            Fault::OldRoot => {
                let before = root_ref(self.roots(ALICE));
                let envelope = self.sign(&self.proposal(), &[ALICE, BOB]).unwrap();
                self.commit(&envelope, &EVERYONE).await;
                let waiting = RootRefRecord { barrier_cleared: false, ..root_ref(self.roots(ALICE)) };
                assert_eq!((self.reclaim(&before).await, self.reclaim(&waiting).await), (0, 0));
            }
            Fault::Repeated => {
                let envelope = self.sign(&self.proposal(), &[ALICE, BOB]).unwrap();
                self.commit(&envelope, &EVERYONE).await;
                self.refused(&envelope, &EVERYONE).await;
                let roots = root_ref(self.roots(ALICE));
                assert!(self.reclaim(&roots).await > 0);
                assert_eq!(self.reclaim(&roots).await, 0);
            }
        }
    }
}

/// Each fault comes in every round, on what the others left behind.
#[tokio::test]
async fn compaction_that_fails_at_any_step_loses_no_unit_and_goes_on() {
    let mut fleet = fleet();
    fleet.settle().await;
    for round in 0..3 {
        for fault in FAULTS {
            println!("round {round}: {fault:?}");
            fleet.inject(fault).await;
            fleet.settle().await;
        }
    }
}

/// The time that a workload ran since the end of the last window that `consumer` signed, if the consumer signs nothing from `gone` on.
fn runs_unpaid(policy: &LedgerPolicy, gone: BootTime, host_late_ms: u64) -> (u64, u64) {
    const VCPUS: u32 = 4;
    let consumer = HostId([2; 32]);
    let mut windows = ReceiptWindows::new(policy).unwrap();
    let id = [7; 16];
    let start = BootTime::from_millis(0);
    let workload = MeteredWorkload {
        workload_id: id,
        provider: HostId([1; 32]),
        provider_owner: owner(ALICE),
        consumer,
        consumer_owner: owner(BOB),
        vcpus: VCPUS,
        runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).unwrap(),
        artifact_root: Digest32([3; 32]),
        kernel_digest: None,
    };
    windows.begin(workload, start).unwrap();
    let (mut now, mut paid_until) = (start, start);
    loop {
        let orders = windows.enforce(now).unwrap();
        if now < gone {
            while let Some((_, receipt)) = windows.unsigned().pop() {
                paid_until = receipt.window_end_boot;
                windows.signed(&receipt);
            }
        }
        if orders == [(id, MeteringOrder::Throttle)] {
            break;
        }
        now = windows.next_deadline(now).unwrap().unwrap();
        if now >= gone {
            now = now.saturating_add_ms(host_late_ms);
        }
    }
    windows.throttled(id, now).unwrap();
    assert!(windows.is_throttled(id) && windows.is_overdue(consumer, now).unwrap());
    let mut charged = 0;
    while let Some((_, receipt)) = windows.unsigned().pop() {
        charged += receipt.resource_vector[0].raw_quantity / u64::from(VCPUS);
        windows.signed(&receipt);
    }
    (now.saturating_sub_ms(paid_until), charged)
}

#[test]
fn a_consumer_that_leaves_owes_no_more_than_a_window_and_its_grace() {
    let policy = LedgerPolicy::default();
    let most = policy.t_receipt_max_ms + policy.t_receipt_grace_ms;
    let mut worst = 0;
    for gone in (0..=2 * most).step_by(1_000) {
        let (ran, charged) = runs_unpaid(&policy, BootTime::from_millis(gone), 0);
        assert!(ran <= most, "ran {ran} ms after leaving at {gone}");
        assert_eq!(charged, ran, "leaving at {gone}");
        worst = worst.max(ran);

        // A provider that was itself suspended meanwhile does not charge for that.
        let (_, charged) = runs_unpaid(&policy, BootTime::from_millis(gone), 3_600_000);
        assert!(charged <= most, "charged {charged} ms after leaving at {gone}");
    }
    assert_eq!(worst, most);
}
