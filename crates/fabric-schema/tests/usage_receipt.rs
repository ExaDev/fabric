//! `UsageReceipt` wire keys and the rules a receipt satisfies on its own.

use fabric_schema::SchemaError;
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{mints_credit, ResourceUsage, StorageSettlementReceipt, TierPerfWeight, UsageReceipt};
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;

fn receipt() -> UsageReceipt {
    UsageReceipt {
        provider_host_id: HostId([1; 32]),
        workload_id: [2; 16],
        receipt_seq: UsageReceipt::FIRST_SEQ,
        prev_receipt_hash: UsageReceipt::CHAIN_START,
        window_start_boot: BootTime::from_millis(1_000),
        window_end_boot: BootTime::from_millis(2_000),
        runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).expect("runtime id"),
        artifact_root: Digest32([3; 32]),
        oci_manifest_digest: Some("sha256:00".into()),
        fabric_kernel_digest: Some(Digest32([4; 32])),
        provider_owner_principal: Some(PrincipalId("org-a".into())),
        consumer_charging_chain: vec![PrincipalId("org-b".into()), PrincipalId("org-b/team".into())],
        pool_scope: Some("pool/example/lab".into()),
        trace_id: Some([5; 16]),
        resource_vector: vec![
            ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, 1_000, TierPerfWeight::ONE)
                .expect("cpu"),
            ResourceUsage::weighted("ext.example/tokens", 7, TierPerfWeight(1_500)).expect("ext"),
        ],
    }
}

#[test]
fn receipt_keys_are_canonical() {
    let encoded = minicbor::to_vec(receipt()).expect("encode");
    let mut d = minicbor::Decoder::new(&encoded);
    let len = d.map().expect("map").expect("definite length");
    let keys: Vec<u64> = (0..len)
        .map(|_| {
            let key = d.u64().expect("key");
            d.skip().expect("value");
            key
        })
        .collect();
    assert_eq!(keys, (1..=15).collect::<Vec<_>>());
    let decoded: UsageReceipt = minicbor::decode(&encoded).expect("decode");
    assert_eq!(decoded, receipt());
}

#[test]
fn weights_scale_units_in_thousandths() {
    assert_eq!(TierPerfWeight(1_500).effective_unit(7), Ok(10));
    assert_eq!(TierPerfWeight::ONE.effective_unit(u64::MAX), Ok(u64::MAX));
    assert!(TierPerfWeight(1_001).effective_unit(u64::MAX).is_err());
    assert_eq!(receipt().total_units(), Ok(1_010));
}

#[test]
fn only_two_known_different_owners_mint_credit() {
    let (a, b) = (PrincipalId("org-a".into()), PrincipalId("org-b".into()));
    let r = receipt();
    assert_eq!(r.mintable_units(Some(&a), Some(&b)), Ok(1_010));
    assert_eq!(r.mintable_units(Some(&a), Some(&a)), Ok(0));
    assert_eq!(r.mintable_units(None, Some(&b)), Ok(0));
    assert_eq!(r.mintable_units(Some(&a), None), Ok(0));
    assert_eq!(r.mintable_units(None, None), Ok(0));
}

/// Usage receipts and storage settlements share one rule, so neither can mint credit the other refuses.
#[test]
fn a_storage_settlement_mints_credit_by_the_rule_of_a_usage_receipt() {
    let (a, b) = (PrincipalId("org-a".into()), PrincipalId("org-b".into()));
    let settlement = StorageSettlementReceipt {
        settlement_id: [1; 16],
        storer_host_id: HostId([1; 32]),
        owner_host_id: HostId([2; 32]),
        byte_hours: 70,
        pos_challenge_epoch: 1,
    };
    let r = receipt();
    for (storer, data_owner) in [
        (Some(&a), Some(&b)),
        (Some(&a), Some(&a)),
        (None, Some(&b)),
        (Some(&a), None),
        (None, None),
    ] {
        let mints = mints_credit(storer, data_owner);
        assert_eq!(settlement.mintable_units(storer, data_owner), if mints { 70 } else { 0 });
        assert_eq!(r.mintable_units(storer, data_owner).map(|units| units > 0), Ok(mints));
    }
    assert!(mints_credit(Some(&a), Some(&b)));
}

#[test]
fn same_owner_receipt_is_valid() {
    let same_owner = UsageReceipt {
        consumer_charging_chain: vec![PrincipalId("org-a".into())],
        ..receipt()
    };
    assert_eq!(same_owner.validate_invariants(), Ok(()));
}

#[test]
fn malformed_receipts_are_refused() {
    assert_eq!(receipt().validate_invariants(), Ok(()));

    let empty_window = UsageReceipt { window_end_boot: BootTime::from_millis(1_000), ..receipt() };
    assert_eq!(empty_window.validate_invariants(), Err(SchemaError::InvalidUsageWindow));

    for (receipt_seq, prev_receipt_hash) in [
        (0, UsageReceipt::CHAIN_START),
        (1, Digest32([9; 32])),
        (2, UsageReceipt::CHAIN_START),
    ] {
        let broken = UsageReceipt { receipt_seq, prev_receipt_hash, ..receipt() };
        assert_eq!(
            broken.validate_invariants(),
            Err(SchemaError::InvalidReceiptChain { seq: receipt_seq })
        );
    }

    let mut repeated = receipt();
    let first = repeated.resource_vector[0].clone();
    repeated.resource_vector.insert(0, first);
    let mut unsorted = receipt();
    unsorted.resource_vector.reverse();
    let mut inflated = receipt();
    inflated.resource_vector[0].effective_unit += 1;
    let mut zero = receipt();
    zero.resource_vector[0].raw_quantity = 0;
    zero.resource_vector[0].effective_unit = 0;
    for (name, bad) in [("repeated", repeated), ("unsorted", unsorted), ("inflated", inflated), ("zero", zero)] {
        assert!(
            matches!(bad.validate_invariants(), Err(SchemaError::InvalidUsageResource(_))),
            "{name}"
        );
    }
}
