//! `shadow_live` fencing thresholds: derivation, ordering and anchors.

use fabric_schema::clock::BootTime;
use fabric_schema::shadow_timing::{ShadowStorageFence, ShadowTiming};
use fabric_schema::SchemaError;

const EPSILON_MS: u64 = 50;

fn timing() -> ShadowTiming {
    ShadowTiming::derive(800, EPSILON_MS).unwrap()
}

fn at(ms: u64) -> BootTime {
    BootTime::from_millis(ms)
}

#[test]
fn thresholds_are_the_architecture_shares_of_t_max_shadow() {
    assert_eq!(
        timing(),
        ShadowTiming {
            t_max_shadow_ms: 800,
            epsilon_ms: 50,
            renewal_interval_ms: 80,
            t_fence_primary_ms: 560,
            t_witness_stale_ms: 680,
            t_shadow_promote_ms: 850,
        }
    );
}

#[test]
fn every_lease_length_is_either_ordered_or_refused() {
    let accepted = (0..=1_100)
        .filter(|&t_max| match ShadowTiming::derive(t_max, EPSILON_MS) {
            Ok(t) => {
                assert!(t.renewal_interval_ms * 10 <= t_max, "{t:?}");
                assert!(t.t_fence_primary_ms < t.t_witness_stale_ms, "{t:?}");
                assert!(t.t_witness_stale_ms < t_max + EPSILON_MS, "{t:?}");
                assert!(t_max + EPSILON_MS <= t.t_shadow_promote_ms, "{t:?}");
                true
            }
            Err(SchemaError::ShadowTiming { .. }) => false,
            Err(other) => panic!("{t_max}: {other}"),
        })
        .collect::<Vec<_>>();
    // Below 10 ms there is no whole millisecond between renewals, and from 950 ms the allowance reaches one second.
    assert_eq!(accepted, (10..950).collect::<Vec<_>>());
}

#[test]
fn each_broken_rule_is_named() {
    let rule = |change: fn(&mut ShadowTiming)| {
        let mut broken = timing();
        change(&mut broken);
        match broken.validate() {
            Err(SchemaError::ShadowTiming { rule }) => rule,
            other => panic!("{broken:?} gave {other:?}"),
        }
    };
    assert_eq!(rule(|t| t.epsilon_ms = 0), "epsilon > 0");
    assert_eq!(rule(|t| t.epsilon_ms = 200), "T_max_shadow + epsilon < 1 s");
    assert_eq!(
        rule(|t| t.renewal_interval_ms = 81),
        "0 < renewal interval <= T_max_shadow / 10"
    );
    assert_eq!(
        rule(|t| t.renewal_interval_ms = 0),
        "0 < renewal interval <= T_max_shadow / 10"
    );
    assert_eq!(rule(|t| t.t_fence_primary_ms = 80), "renewal interval < T_fence_primary");
    assert_eq!(rule(|t| t.t_fence_primary_ms = 680), "T_fence_primary < T_witness_stale");
    assert_eq!(rule(|t| t.t_witness_stale_ms = 850), "T_witness_stale < T_max_shadow + epsilon");
    assert_eq!(
        rule(|t| t.t_shadow_promote_ms = 849),
        "T_max_shadow + epsilon <= T_shadow_promote"
    );
}

#[test]
fn primary_fences_before_the_witness_acts_whatever_the_request_took() {
    let t = timing();
    let req_send = at(10_000);
    // The witness sends its grant after the primary sent the request, so its anchor is never earlier.
    for transit_ms in [0, 1, 40, 500] {
        let grant_send = at(10_000 + transit_ms);
        let first = |holds: &dyn Fn(BootTime) -> bool| {
            (10_000..12_000).find(|&ms| holds(at(ms))).unwrap()
        };
        let fenced = first(&|now| t.primary_is_fenced(req_send, now));
        let stale = first(&|now| t.witness_lease_is_stale(grant_send, now));
        let promoted =
            first(&|now| t.may_promote_shadow(grant_send, now, ShadowStorageFence::NoWritableLease));
        assert_eq!(fenced, 10_560);
        assert_eq!(stale, 10_680 + transit_ms);
        assert_eq!(promoted, 10_850 + transit_ms);
        assert!(promoted - fenced > EPSILON_MS);
    }
    assert_eq!(t.renewal_due_at(req_send), at(10_080));
}

#[test]
fn writable_storage_also_needs_its_barrier_cleared() {
    let t = timing();
    let grant_send = at(0);
    let promote = |now, barrier_cleared| {
        t.may_promote_shadow(grant_send, at(now), ShadowStorageFence::WritableLease { barrier_cleared })
    };
    assert!(!promote(10_000, false));
    assert!(promote(850, true));
    assert!(!promote(849, true));
}

#[test]
fn an_unbounded_anchor_never_wraps_into_a_promotion() {
    let t = timing();
    assert!(!t.may_promote_shadow(at(u64::MAX - 1), at(5), ShadowStorageFence::NoWritableLease));
}
