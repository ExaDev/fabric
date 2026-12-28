use fabric_node::shadow_live::{ShadowLivePolicy, evaluate_shadow_live_admission};
use fabric_schema::runtime::HaMode;
use overwire::UnderlayTier;

/// Nothing makes up for a device of this host: the other host has no such device, so its copy of the session could not go on.
#[test]
fn a_session_with_something_of_its_host_gets_no_shadow_whatever_else_it_has() {
    for underlay_tier in [UnderlayTier::DirectThunderbolt, UnderlayTier::DirectLan] {
        for (bmc_pdu_fence, writable_layer2) in [(false, false), (false, true), (true, false), (true, true)] {
            let bound = ShadowLivePolicy {
                confidential: false,
                underlay_tier,
                rtt_us: 200,
                bmc_pdu_fence,
                lan_witness_domains: 5,
                max_witness_rtt_us: 200,
                t_max_shadow_ms: 800,
                lan_storage_domains: 5,
                writable_layer2,
                node_bound_lease: true,
            };
            let refused = evaluate_shadow_live_admission(&bound);
            assert!(!refused.admitted, "{bound:?}");
            assert_eq!(refused.effective_ha_mode, HaMode::DefaultNonLockstep);
            assert!(refused.reason.contains("node-bound"), "{refused:?}");

            let yielded = ShadowLivePolicy { node_bound_lease: false, ..bound };
            let granted = evaluate_shadow_live_admission(&yielded);
            assert!(granted.admitted, "{yielded:?}: {granted:?}");
            assert_eq!(granted.effective_ha_mode, HaMode::ShadowLive);
        }
    }
}
