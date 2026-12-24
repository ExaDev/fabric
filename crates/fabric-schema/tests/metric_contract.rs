//! Metric attribute, deadband and refresh contract of architecture Section 6.1.

use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelMetricDescriptor;
use fabric_schema::resources::{
    all_core_metric_descriptors, DeadbandFilter, HostComputeMetrics, HostMemoryMetrics,
    ManifestRefresh, MetricPolarity, MetricRole, ResourceScope, SourceClass, StoragePoolMetrics,
};

/// Enumerate an index-only enum from the wire, so a variant added or removed without this test changing is seen.
fn variants<T>() -> Vec<T>
where
    T: for<'b> minicbor::Decode<'b, ()>,
{
    (0u32..64)
        .filter_map(|index| {
            let encoded = minicbor::to_vec(index).unwrap();
            minicbor::decode(&encoded).ok()
        })
        .collect()
}

#[test]
fn source_class_and_polarity_are_the_sets_of_section_6_1() {
    use SourceClass::*;
    assert_eq!(
        variants::<SourceClass>(),
        [HardwareCounter, KernelPsi, ActiveFlow, PeerMeasured, GatewayReported, OperatorDeclared]
    );
    use MetricPolarity::*;
    assert_eq!(variants::<MetricPolarity>(), [HigherBetter, LowerBetter, ThresholdBool]);
}

#[test]
fn core_metrics_declare_provenance_and_direction() {
    for metric in all_core_metric_descriptors() {
        let name = metric.metric_name;
        assert_eq!(
            metric.scope == ResourceScope::Edge,
            metric.source_class == SourceClass::PeerMeasured,
            "{name}: edge metrics, and only those, are measured by the consuming peer"
        );
        assert_eq!(
            name.contains(".psi_") || name.contains("_psi_"),
            metric.source_class == SourceClass::KernelPsi,
            "{name}: pressure-stall metrics, and only those, come from kernel PSI"
        );
        if metric.role == MetricRole::PressureTrigger {
            assert_eq!(metric.polarity, MetricPolarity::LowerBetter, "{name}: less pressure is better");
        }
        if metric.role == MetricRole::ConstraintPredicate {
            assert_eq!(metric.polarity, MetricPolarity::HigherBetter, "{name}: more headroom is better");
        }
    }
}

#[test]
fn deadband_publishes_on_the_boundary_itself() {
    // Every value is a sum of powers of two, so the differences are exact.
    let filter = DeadbandFilter::new(0.25);
    for (previous, current) in [(1.0, 1.25), (1.25, 1.0), (-0.125, 0.125)] {
        assert!(filter.should_publish(previous, current), "{previous} -> {current}");
    }
    assert!(!filter.should_publish(1.0, 1.25 - f64::EPSILON));
    assert!(!filter.should_publish(1.0, 1.0));
}

/// Manifest mixing time-to-live values, so the shortest one has to govern.
fn manifest() -> Vec<OtelMetricDescriptor> {
    let metrics = [
        StoragePoolMetrics::otel_descriptors(),
        HostComputeMetrics::otel_descriptors(),
        HostMemoryMetrics::otel_descriptors(),
    ]
    .concat();
    let ttls = metrics.iter().map(|metric| metric.freshness_ttl_ms);
    assert_ne!(ttls.clone().min(), ttls.max(), "the manifest must mix time-to-live values");
    metrics
}

/// Publish a constant manifest at each refresh deadline until `stops_at`, losing the publications in `lost`, and return the first millisecond before `until` at which the consumer sees an expired metric.
///
/// The consumer's boot clock has its own epoch, since boot clocks of two hosts are not comparable.
fn first_expiry(lost: &[u32], stops_at: u64, until: u64) -> Option<u64> {
    const CONSUMER_EPOCH_MS: u64 = 5_000_000;
    let metrics = manifest();
    let refresh = ManifestRefresh::for_metrics(&metrics).unwrap();
    let mut due = BootTime::from_millis(0);
    let mut sequence = 0;
    let mut received_at = None;
    (0..until).find(|&now| {
        let consumer_now = BootTime::from_millis(CONSUMER_EPOCH_MS + now);
        if now < stops_at && due.is_expired_at(BootTime::from_millis(now)) {
            if !lost.contains(&sequence) {
                received_at = Some(consumer_now);
            }
            sequence += 1;
            due = refresh.due_at(BootTime::from_millis(now));
        }
        let received_at = received_at.unwrap();
        metrics.iter().any(|metric| metric.expires_at(received_at).is_expired_at(consumer_now))
    })
}

#[test]
fn constant_metric_survives_one_lost_refresh_and_expires_with_its_publisher() {
    let shortest_ttl = manifest().iter().map(|metric| metric.freshness_ttl_ms).min().unwrap();
    let until = 8 * shortest_ttl;

    assert_eq!(first_expiry(&[], until, until), None);
    assert_eq!(first_expiry(&[1], until, until), None);
    assert_eq!(first_expiry(&[1, 3, 5], until, until), None, "one loss at a time never expires");
    assert!(first_expiry(&[1, 2, 3], until, until).is_some(), "the consumer model can expire");

    // The last publication before the stop is the one at time zero.
    assert_eq!(first_expiry(&[], 1, until), Some(shortest_ttl));
}

#[test]
fn refresh_is_due_within_a_third_of_the_shortest_time_to_live() {
    let metrics = manifest();
    let shortest_ttl = metrics.iter().map(|metric| metric.freshness_ttl_ms).min().unwrap();
    let published = BootTime::from_millis(1_000);
    let due = ManifestRefresh::for_metrics(&metrics).unwrap().due_at(published);
    assert!(due > published);
    assert!(3 * due.saturating_sub_ms(published) <= shortest_ttl);
    assert_eq!(ManifestRefresh::for_metrics(&[]), None);
}
