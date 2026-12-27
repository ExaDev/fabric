//! What a `UsageReceipt` may charge for, and between whom: the slot cap where no TEE attests a clock and counters (Section 6.10), and the `PeeringGrant` between two fabrics.

use ed25519_dalek::SigningKey;
use fabric_ledger::windows::{MeteredWorkload, ReceiptWindows};
use fabric_ledger::{FabricLedger, LedgerPolicy, WorkloadMeter};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{
    CoseSignEnvelope, PEERING_GRANT_AAD, PeeringGrant, ResourceUsage, TierPerfWeight, USAGE_RECEIPT_AAD,
    UsageReceipt,
};
use fabric_schema::identity::{FabricId, HostId, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{FabricError, FabricResult, UsageLedger};

const WORKLOAD: [u8; 16] = [7; 16];
const SLOT_CAP: u32 = 2;
const HERE: FabricId = FabricId([1; 5]);
const THERE: FabricId = FabricId([2; 5]);
const ELSEWHERE: FabricId = FabricId([3; 5]);
const NOW_MS: u64 = 1_000;

struct Host {
    key: SigningKey,
    owner: PrincipalId,
}

impl Host {
    fn new(seed: u8, owner: &str) -> Self {
        Self { key: SigningKey::from_bytes(&[seed; 32]), owner: PrincipalId(owner.into()) }
    }

    fn id(&self) -> HostId {
        HostId(self.key.verifying_key().to_bytes())
    }

    fn join(&self, ledger: &FabricLedger, foreign_fabric: Option<FabricId>) {
        ledger.register_host_verifier(self.id(), self.key.verifying_key(), foreign_fabric).unwrap();
        ledger.set_owner_principal(self.id(), self.owner.0.clone()).unwrap();
    }
}

fn sign<T: minicbor::Encode<()>>(value: &T, signers: &[&Host], aad: &[u8]) -> CoseSignEnvelope {
    let signers: Vec<_> = signers.iter().map(|host| (host.id(), &host.key)).collect();
    CoseSignEnvelope::sign_ed25519_multi(&signers, None, minicbor::to_vec(value).unwrap(), aad).unwrap()
}

/// The receipt that the provider makes of the first whole window of a workload with [`SLOT_CAP`] processors.
fn metered_receipt(policy: &LedgerPolicy, provider: &Host, consumer: &Host) -> UsageReceipt {
    let mut windows = ReceiptWindows::new(policy).unwrap();
    let workload = MeteredWorkload {
        workload_id: WORKLOAD,
        provider: provider.id(),
        provider_owner: provider.owner.clone(),
        consumer: consumer.id(),
        consumer_owner: consumer.owner.clone(),
        vcpus: SLOT_CAP,
        runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).unwrap(),
        artifact_root: Digest32([1; 32]),
        kernel_digest: None,
    };
    windows.begin(workload, BootTime::from_millis(NOW_MS)).unwrap();
    windows.enforce(BootTime::from_millis(NOW_MS + policy.t_receipt_max_ms)).unwrap();
    windows.unsigned().remove(0).1
}

fn charging(receipt: &UsageReceipt, dimension: &str, quantity: u64) -> UsageReceipt {
    let usage = ResourceUsage::weighted(dimension, quantity, TierPerfWeight::ZERO).unwrap();
    UsageReceipt { resource_vector: vec![usage], ..receipt.clone() }
}

fn denied(result: FabricResult<()>, reason: &str) {
    let refusal = result.unwrap_err();
    assert!(matches!(&refusal, FabricError::Denied(why) if why.contains(reason)), "{reason}: {refusal}");
}

#[tokio::test]
async fn without_attested_counters_the_slot_cap_times_the_window_is_the_ceiling() {
    let [provider, consumer] = [Host::new(1, "lender"), Host::new(2, "borrower")];
    let policy = LedgerPolicy::default();
    let ledger = FabricLedger::new(policy);
    provider.join(&ledger, None);
    consumer.join(&ledger, None);
    let meter = WorkloadMeter { vcpus: SLOT_CAP, attested_cycles: false };
    ledger.meter_workload(provider.id(), WORKLOAD, meter).unwrap();
    let offer = async |receipt: &UsageReceipt| {
        ledger.record_window_receipt(sign(receipt, &[&provider, &consumer], USAGE_RECEIPT_AAD)).await
    };

    let receipt = metered_receipt(&policy, &provider, &consumer);
    let ceiling = policy.t_receipt_max_ms * u64::from(SLOT_CAP);
    assert_eq!(receipt.raw_quantity(ResourceUsage::CPU_CORE_MS), ceiling);
    denied(offer(&charging(&receipt, ResourceUsage::CPU_CORE_MS, ceiling + 1)).await, "slot cap");
    // The consumer signed the count, but nothing shows that the host did not make it up.
    denied(offer(&charging(&receipt, ResourceUsage::PMC_CYCLES, 1)).await, "attests");
    offer(&receipt).await.unwrap();
    let earned = ledger.query_balance(provider.id(), consumer.id()).await.unwrap();
    assert_eq!(earned, i64::try_from(ceiling / 1_000).unwrap());
}

#[tokio::test]
async fn attested_cycles_are_bounded_by_the_slot_cap_at_the_highest_frequency() {
    let [provider, consumer] = [Host::new(1, "lender"), Host::new(2, "borrower")];
    let policy = LedgerPolicy::default();
    let ledger = FabricLedger::new(policy);
    provider.join(&ledger, None);
    consumer.join(&ledger, None);
    let offer = async |receipt: &UsageReceipt| {
        ledger.record_window_receipt(sign(receipt, &[&provider, &consumer], USAGE_RECEIPT_AAD)).await
    };

    let receipt = metered_receipt(&policy, &provider, &consumer);
    let ceiling = policy.t_receipt_max_ms / 1_000 * policy.max_cpu_freq_hz * u64::from(SLOT_CAP);
    let at_ceiling = charging(&receipt, ResourceUsage::PMC_CYCLES, ceiling);
    denied(offer(&at_ceiling).await, "attests");
    // The quote is of one VM, so it says nothing of another workload on the host.
    let meter = WorkloadMeter { vcpus: SLOT_CAP, attested_cycles: true };
    ledger.meter_workload(provider.id(), [8; 16], meter).unwrap();
    denied(offer(&at_ceiling).await, "attests");
    ledger.meter_workload(provider.id(), WORKLOAD, meter).unwrap();
    denied(offer(&charging(&receipt, ResourceUsage::PMC_CYCLES, ceiling + 1)).await, "physical ceiling");
    offer(&at_ceiling).await.unwrap();
}

#[tokio::test]
async fn usage_crosses_to_another_fabric_only_under_a_grant_of_both() {
    let [local, peer, third] = [Host::new(1, "lender"), Host::new(2, "borrower"), Host::new(3, "other")];
    let policy = LedgerPolicy::default();
    let ledger = FabricLedger::new(policy);
    local.join(&ledger, None);
    peer.join(&ledger, Some(THERE));
    third.join(&ledger, Some(ELSEWHERE));
    let offer = async |provider: &Host, consumer: &Host| {
        let receipt = metered_receipt(&policy, provider, consumer);
        ledger.record_window_receipt(sign(&receipt, &[provider, consumer], USAGE_RECEIPT_AAD)).await
    };
    let grant = PeeringGrant {
        grant_id: [1; 16],
        peering_hop: 0,
        issuer_fabric_id: HERE,
        peer_fabric_id: THERE,
        residency_allow: vec![],
        bilateral_wg_vip: [0; 16],
        expires_at_ms: NOW_MS + 24 * 3_600_000,
    };
    let register = |grant: &PeeringGrant, signers: &[&Host]| {
        let party = |host: &Host| (host.id(), host.key.verifying_key());
        let envelope = sign(grant, signers, PEERING_GRANT_AAD);
        ledger.register_peering_grant(&envelope, party(&local), party(&peer), HERE, NOW_MS)
    };

    for (refused, signers, case) in [
        (grant.clone(), vec![&local], "one side alone"),
        (PeeringGrant { peering_hop: 1, ..grant.clone() }, vec![&local, &peer], "a second hop"),
        (PeeringGrant { expires_at_ms: NOW_MS, ..grant.clone() }, vec![&local, &peer], "a grant that is over"),
        (PeeringGrant { issuer_fabric_id: ELSEWHERE, ..grant.clone() }, vec![&local, &peer], "two other fabrics"),
    ] {
        assert!(register(&refused, &signers).is_err(), "{case}");
        denied(offer(&local, &peer).await, "no PeeringGrant is in force");
    }

    register(&grant, &[&local, &peer]).unwrap();
    offer(&local, &peer).await.unwrap();
    assert!(ledger.query_balance(local.id(), peer.id()).await.unwrap() > 0);
    // The grant does not carry on to a fabric that the other one may have a grant with.
    denied(offer(&local, &third).await, "no PeeringGrant is in force");
    denied(offer(&peer, &third).await, "neither side");
}
