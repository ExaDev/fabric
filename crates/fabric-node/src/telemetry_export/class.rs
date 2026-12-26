//! In which class the export runs, and when it does not (Architecture Section 6.9).

use fabric_otel::OtelRingStore;
use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelSignalKind;
use fabric_schema::resources::SharedWanMetrics;
use fabric_traits::QosClass;

use super::Hold;

pub(super) const SIGNALS: [OtelSignalKind; 4] = [
    OtelSignalKind::Traces,
    OtelSignalKind::Metrics,
    OtelSignalKind::Logs,
    OtelSignalKind::Profiles,
];

/// What this host knows of the quota of its uplink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Quota {
    /// Nobody ever said that there is one.
    None,
    Unknown,
    Remaining(u64),
}

/// The class of the export, or why nothing is exported.
pub(super) fn class_of(is_metered: bool, quota: Quota, reserve_bytes: u64) -> Result<QosClass, Hold> {
    /// Most that the export sends before new records come in, which is all that the rings hold.
    const BACKLOG_BYTES: u64 = (SIGNALS.len() * OtelRingStore::RING_BYTES) as u64;
    let spare_bytes = match quota {
        Quota::Unknown => return Err(Hold::QuotaUnknown),
        Quota::None if is_metered => return Err(Hold::Metered),
        Quota::None => return Ok(QosClass::P4TelemetryBatch),
        Quota::Remaining(left) => left.saturating_sub(reserve_bytes),
    };
    match spare_bytes {
        0 => Err(Hold::QuotaReserved),
        1..BACKLOG_BYTES => Ok(QosClass::P5BackgroundScrub),
        _ if is_metered => Ok(QosClass::P5BackgroundScrub),
        _ => Ok(QosClass::P4TelemetryBatch),
    }
}

/// When a report about the quota that came in at `received` is too old to go by.
pub(super) fn quota_expires_at(received: BootTime) -> BootTime {
    const METRIC: &str = "core.net.wan.remaining_quota_bytes";
    SharedWanMetrics::otel_descriptors()
        .iter()
        .find(|descriptor| descriptor.metric_name == METRIC)
        .expect("the record of an uplink has its quota")
        .expires_at(received)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESERVE: u64 = 1_000;
    const BACKLOG: u64 = (SIGNALS.len() * OtelRingStore::RING_BYTES) as u64;
    const BATCH: Result<QosClass, Hold> = Ok(QosClass::P4TelemetryBatch);
    const BACKGROUND: Result<QosClass, Hold> = Ok(QosClass::P5BackgroundScrub);

    #[test]
    fn a_link_and_the_quota_of_its_uplink_decide_the_class_together() {
        let table = [
            // Quota, on a link that is not metered, on one that is.
            (Quota::None, BATCH, Err(Hold::Metered)),
            (Quota::Unknown, Err(Hold::QuotaUnknown), Err(Hold::QuotaUnknown)),
            (Quota::Remaining(0), Err(Hold::QuotaReserved), Err(Hold::QuotaReserved)),
            (Quota::Remaining(RESERVE), Err(Hold::QuotaReserved), Err(Hold::QuotaReserved)),
            (Quota::Remaining(RESERVE + 1), BACKGROUND, BACKGROUND),
            (Quota::Remaining(RESERVE + BACKLOG - 1), BACKGROUND, BACKGROUND),
            (Quota::Remaining(RESERVE + BACKLOG), BATCH, BACKGROUND),
        ];
        for (quota, free, metered) in table {
            assert_eq!(class_of(false, quota, RESERVE), free, "{quota:?}");
            assert_eq!(class_of(true, quota, RESERVE), metered, "{quota:?} on a metered link");
        }
    }
}
