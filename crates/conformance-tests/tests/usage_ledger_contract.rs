//! `UsageLedger` contract, run through the trait object against every implementation in the workspace.

use conformance_tests::{InMemoryUsageLedger, LedgerParty};
use ed25519_dalek::SigningKey;
use fabric_ledger::FabricLedger;
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{ResourceUsage, TierPerfWeight, UsageReceipt};
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::UsageLedger;

const UNITS: u64 = 40;

fn principal(name: &str) -> PrincipalId {
    PrincipalId(name.into())
}

fn party(seed: u8, owner: Option<&str>) -> LedgerParty {
    LedgerParty {
        signing_key: SigningKey::from_bytes(&[seed; 32]),
        owner: owner.map(principal),
    }
}

fn receipt(provider: HostId, workload: u8, provider_owner: Option<&str>, chain: &[&str]) -> UsageReceipt {
    UsageReceipt {
        provider_host_id: provider,
        workload_id: [workload; 16],
        receipt_seq: UsageReceipt::FIRST_SEQ,
        prev_receipt_hash: UsageReceipt::CHAIN_START,
        window_start_boot: BootTime::from_millis(1_000),
        window_end_boot: BootTime::from_millis(2_000),
        runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).unwrap(),
        artifact_root: Digest32([1; 32]),
        oci_manifest_digest: None,
        fabric_kernel_digest: None,
        provider_owner_principal: provider_owner.map(principal),
        consumer_charging_chain: chain.iter().copied().map(principal).collect(),
        pool_scope: None,
        trace_id: None,
        resource_vector: vec![
            ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, UNITS, TierPerfWeight::ONE).unwrap(),
        ],
    }
}

async fn admit(ledger: &dyn UsageLedger, receipt: &UsageReceipt, consumer: HostId) -> bool {
    let envelope = ledger.counter_sign_receipt(receipt, consumer).await.unwrap();
    ledger.record_window_receipt(envelope).await.is_ok()
}

async fn assert_contract(ledger: &dyn UsageLedger, parties: &[LedgerParty; 4]) {
    let [provider, consumer, sibling, unowned] = parties.each_ref().map(LedgerParty::host_id);
    let units = i64::try_from(UNITS).unwrap();

    // Two known, different owners: credit accrues along the chain and only along it.
    let first = receipt(provider, 1, Some("org-a"), &["org-b", "org-b/team"]);
    assert!(admit(ledger, &first, consumer).await);
    assert_eq!(ledger.query_balance(provider, consumer).await.unwrap(), units);
    assert_eq!(ledger.query_balance(consumer, provider).await.unwrap(), -units);
    assert!(!admit(ledger, &first, consumer).await, "replay");
    let second = UsageReceipt {
        receipt_seq: 2,
        prev_receipt_hash: first.chain_hash().unwrap(),
        ..first.clone()
    };
    let forked = UsageReceipt { prev_receipt_hash: Digest32([9; 32]), ..second.clone() };
    assert!(!admit(ledger, &forked, consumer).await, "wrong previous hash");
    let skipped = UsageReceipt { receipt_seq: 3, ..second.clone() };
    assert!(!admit(ledger, &skipped, consumer).await, "sequence gap");
    assert!(admit(ledger, &second, consumer).await);
    assert_eq!(ledger.query_balance(provider, consumer).await.unwrap(), 2 * units);

    // A payload changed after signing is refused.
    let third = UsageReceipt {
        receipt_seq: 3,
        prev_receipt_hash: second.chain_hash().unwrap(),
        ..second.clone()
    };
    let mut tampered = ledger.counter_sign_receipt(&third, consumer).await.unwrap();
    tampered.payload =
        minicbor::to_vec(UsageReceipt { pool_scope: Some("pool/x".into()), ..third }).unwrap();
    assert!(ledger.record_window_receipt(tampered).await.is_err());

    // Same owner: admitted, recorded in its chain, no credit.
    let showback = receipt(provider, 2, Some("org-a"), &["org-a"]);
    assert!(admit(ledger, &showback, sibling).await);
    assert!(!admit(ledger, &showback, sibling).await, "showback receipts are chained too");
    assert_eq!(ledger.query_balance(provider, sibling).await.unwrap(), 0);

    // Owner unknown on either side: admitted, no credit.
    assert!(admit(ledger, &receipt(provider, 3, None, &["org-b"]), consumer).await);
    assert!(admit(ledger, &receipt(provider, 4, Some("org-a"), &[]), consumer).await);
    assert!(admit(ledger, &receipt(provider, 5, Some("org-a"), &["org-c"]), unowned).await);
    assert!(admit(ledger, &receipt(unowned, 6, Some("org-c"), &["org-b"]), consumer).await);
    assert_eq!(ledger.query_balance(provider, consumer).await.unwrap(), 2 * units);
    assert_eq!(ledger.query_balance(provider, unowned).await.unwrap(), 0);
    assert_eq!(ledger.query_balance(unowned, consumer).await.unwrap(), 0);

    // An owner the ledger knows to be someone else is refused.
    assert!(!admit(ledger, &receipt(provider, 7, Some("org-c"), &["org-b"]), consumer).await);
}

fn parties() -> [LedgerParty; 4] {
    [
        party(1, Some("org-a")),
        party(2, Some("org-b")),
        party(3, Some("org-a")),
        party(4, None),
    ]
}

#[tokio::test]
async fn in_memory_ledger_meets_the_contract() {
    let parties = parties();
    assert_contract(&InMemoryUsageLedger::new(parties.clone()), &parties).await;
}

#[tokio::test]
async fn fabric_ledger_meets_the_contract() {
    let parties = parties();
    let ledger = FabricLedger::default();
    for party in &parties {
        ledger.register_host_signer(party.host_id(), party.signing_key.clone()).unwrap();
        if let Some(owner) = &party.owner {
            ledger.set_owner_principal(party.host_id(), owner.0.clone()).unwrap();
        }
    }
    assert_contract(&ledger, &parties).await;
}
