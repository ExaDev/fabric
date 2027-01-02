//! Sends what the ring of this host holds to a collector that the operator names (Architecture Section 6.9).
//!
//! The collector is the server of an egress route, so its credential stays in the vault and the gateway of this host adds it. The ring goes on in the meantime, and an export takes up where the last one ended.
//!
//! The export is in the class [`P4TelemetryBatch`](fabric_traits::QosClass::P4TelemetryBatch), in which it sends one request at a time until the collector has everything. The module `class` says when it falls to [`P5BackgroundScrub`](fabric_traits::QosClass::P5BackgroundScrub), in which it sends one request of each signal in a round, on connections that the network treats as Lower Effort, and when the records stay in the ring.

use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use fabric_otel::ExportProgress;
use fabric_schema::clock::BootTime;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::daemon::{FabricDaemon, write_state_file};

#[cfg(unix)]
mod class;
#[cfg(unix)]
use class::Quota;

/// The collector of this host, in its state directory.
const COLLECTOR_FILE: &str = "telemetry-collector.cbor";

/// Whether the link that the export would use is billed by its traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum Link {
    /// The operating system says it each time.
    #[n(0)]
    Detect,
    /// The operator says it is.
    #[n(1)]
    Metered,
    /// The operator says it is not.
    #[n(2)]
    Unmetered,
}

/// Where the telemetry of this host goes.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Collector {
    /// The egress route to it.
    #[n(0)]
    pub route: String,
    #[n(1)]
    pub link: Link,
    /// The server and base path that the route had when the operator named it. A route that a peer has since given another server gets nothing.
    #[n(2)]
    pub server: String,
    #[n(3)]
    pub base_path: String,
    /// How many bytes of the quota of the uplink the export leaves alone.
    #[n(4)]
    pub quota_reserve_bytes: u64,
}

/// What is left of the quota of an uplink, which every host behind it draws on: `core.net.wan.remaining_quota_bytes` of [`SharedWanMetrics`](fabric_schema::resources::SharedWanMetrics).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct UplinkQuota {
    #[n(0)]
    pub shared_domain_id: String,
    #[n(1)]
    pub remaining_quota_bytes: u64,
}

/// Why the records stay in the ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum Hold {
    /// The link is metered, and nobody says how much of it is paid for.
    #[n(0)]
    Metered,
    /// What is left of the quota is for others.
    #[n(1)]
    QuotaReserved,
    /// The uplink has a quota, and the last report about it is too old to go by.
    #[n(2)]
    QuotaUnknown,
}

/// What the last round of the export came to.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum Outcome {
    /// The collector has what it can get.
    #[n(0)]
    Exported,
    /// The records wait in the ring.
    #[n(1)]
    Held(#[n(0)] Hold),
    /// What is left waits in the ring, and is tried again.
    #[n(2)]
    Failed(#[n(0)] String),
    /// The collector got one request of each signal that has records, and the next ones go out in the next round.
    #[n(3)]
    Slowed,
}

/// The export as the operator sees it.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ExportStatus {
    #[n(0)]
    pub collector: Collector,
    /// `None` until the first round ends.
    #[n(1)]
    pub outcome: Option<Outcome>,
    #[n(2)]
    pub progress: Vec<ExportProgress>,
    /// The last report about the uplink, however old.
    #[n(3)]
    pub quota: Option<UplinkQuota>,
}

/// What the task of the export and the requests about it share.
#[derive(Debug, Default)]
pub(crate) struct TelemetryExport {
    /// Held for one request to the collector, or while the operator names another.
    changing: AsyncMutex<()>,
    /// The operator changed something, so the next round is now.
    changed: Notify,
    outcome: Mutex<Option<Outcome>>,
    /// The last report about the uplink, and when it came in.
    quota: Mutex<Option<(UplinkQuota, BootTime)>>,
}

impl TelemetryExport {
    fn set_outcome(&self, outcome: Option<Outcome>) {
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner) = outcome;
    }

    fn reported_quota(&self) -> Option<(UplinkQuota, BootTime)> {
        self.quota.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The quota at `now`, where a collector with the reserve `reserve_bytes` says that there is one.
    #[cfg(unix)]
    fn quota(&self, now: BootTime, reserve_bytes: u64) -> Quota {
        match self.reported_quota() {
            None if reserve_bytes == 0 => Quota::None,
            Some((report, received)) if now < class::quota_expires_at(received) => {
                Quota::Remaining(report.remaining_quota_bytes)
            }
            _ => Quota::Unknown,
        }
    }
}

impl FabricDaemon {
    /// Take note of how much the uplink of this host may still carry. The next round goes by it. A report starts no round, so that frequent reports do not speed up an export that a small quota slowed down.
    pub(crate) fn report_uplink_quota(&self, quota: UplinkQuota) {
        let report = Some((quota, BootTime::now()));
        *self.telemetry_export.quota.lock().unwrap_or_else(PoisonError::into_inner) = report;
    }

    fn collector(&self) -> FabricResult<Option<Collector>> {
        match std::fs::read(self.config.state_dir.join(COLLECTOR_FILE)) {
            Ok(bytes) => minicbor::decode(&bytes)
                .map(Some)
                .map_err(|e| FabricError::InvalidState(format!("decode the collector: {e}"))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(FabricError::Transport(format!("read the collector: {e}"))),
        }
    }

    /// End the export. The ring keeps what it holds.
    pub(crate) async fn end_telemetry_export(&self) -> FabricResult<()> {
        let _changing = self.telemetry_export.changing.lock().await;
        self.telemetry_export.set_outcome(None);
        match std::fs::remove_file(self.config.state_dir.join(COLLECTOR_FILE)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                Err(FabricError::Transport(format!("remove the collector: {e}")))
            }
            _ => Ok(()),
        }
    }

    /// The export of this host, or `None` if it has no collector.
    pub(crate) async fn telemetry_export_status(&self) -> FabricResult<Option<ExportStatus>> {
        let Some(collector) = self.collector()? else { return Ok(None) };
        let outcome =
            self.telemetry_export.outcome.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let progress = self.telemetry.export_progress().await?;
        let quota = self.telemetry_export.reported_quota().map(|(quota, _)| quota);
        Ok(Some(ExportStatus { collector, outcome, progress, quota }))
    }

    #[cfg(not(unix))]
    pub(crate) async fn export_telemetry_to(&self, _: String, _: Link, _: u64) -> FabricResult<()> {
        Err(FabricError::Unsupported("this host has no egress gateway".into()))
    }
}

#[cfg(unix)]
mod sending {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use fabric_otel::{ExportBatch, TelemetryEntry};
    use fabric_otel::decode::http_path;
    use fabric_otel::encode::{encode, rejected, zstd_protobuf};
    use fabric_proxy::egress::{Answer, EgressGateway, EgressRoute, EgressVault};
    use fabric_schema::otel::OtelSignalKind;
    use fabric_traits::QosClass;
    use super::class::{SIGNALS, class_of};
    use super::*;
    use crate::daemon::hex_encode;
    use crate::egress::HostVault;

    /// The wait between two rounds, in which a batch gathers.
    const INTERVAL: Duration = Duration::from_secs(5);

    /// Most records in one request.
    const MAX_RECORDS: usize = 512;

    /// Most bytes of the ring in one request. OTLP receivers take 4 MiB unless they are told otherwise, and the OTLP form of a record can be larger than that in the ring.
    const MAX_BYTES: usize = 1024 * 1024;

    /// What came of one step of the export of a signal.
    enum Step {
        /// The host has no collector.
        Off,
        Held(Hold),
        /// The collector has all records of the signal.
        Done,
        /// The collector took a batch, which was sent in this class.
        Sent(QosClass),
        /// The collector does not take a batch of this many records, though it may take some of them.
        TooMany(usize),
        /// The collector does not take the one record that was sent.
        Refused,
        Failed { why: String, retry_after: Option<Duration> },
    }

    impl From<FabricError> for Step {
        fn from(error: FabricError) -> Self {
            Self::Failed { why: error.to_string(), retry_after: None }
        }
    }

    impl Collector {
        fn is_server_of(&self, route: &EgressRoute) -> bool {
            self.server == route.server && self.base_path == route.base_path
        }
    }

    /// The gateway of this host in each class that the export can have.
    struct Gateways {
        batch: EgressGateway,
        background: EgressGateway,
    }

    impl Gateways {
        fn new(daemon: &FabricDaemon) -> FabricResult<Self> {
            Ok(Self {
                batch: daemon.host_gateway(QosClass::P4TelemetryBatch)?,
                background: daemon.host_gateway(QosClass::P5BackgroundScrub)?,
            })
        }

        fn of(&self, class: QosClass) -> &EgressGateway {
            if class == QosClass::P5BackgroundScrub { &self.background } else { &self.batch }
        }
    }

    async fn is_metered(link: Link) -> FabricResult<bool> {
        match link {
            Link::Detect => crate::link_cost::is_metered().await,
            Link::Metered => Ok(true),
            Link::Unmetered => Ok(false),
        }
    }

    impl FabricDaemon {
        /// The egress route `name`, if this host is a gateway of it.
        fn route_of_collector(&self, name: &str) -> FabricResult<EgressRoute> {
            HostVault(self.clone()).route(name).ok_or_else(|| {
                FabricError::NotFound(format!("this host is no gateway of an egress route '{name}'"))
            })
        }

        /// Send the telemetry of this host to the server of the egress route `route` from now on. A server that the export did not go to before gets everything that the ring holds.
        pub(crate) async fn export_telemetry_to(
            &self,
            route: String,
            link: Link,
            quota_reserve_bytes: u64,
        ) -> FabricResult<()> {
            let EgressRoute { server, base_path, .. } = self.route_of_collector(&route)?;
            // Refused here and not at the first round, since the operator can say it.
            is_metered(link).await?;
            let collector = Collector { route, link, server, base_path, quota_reserve_bytes };
            let bytes = minicbor::to_vec(&collector)
                .map_err(|e| FabricError::InvalidState(format!("encode the collector: {e}")))?;
            let _changing = self.telemetry_export.changing.lock().await;
            let is_known = self.collector()?.is_some_and(|before| {
                before.server == collector.server && before.base_path == collector.base_path
            });
            if !is_known {
                self.telemetry.restart_export().await?;
            }
            write_state_file(&self.config.state_dir, COLLECTOR_FILE, &bytes)?;
            self.telemetry_export.set_outcome(None);
            self.telemetry_export.changed.notify_one();
            Ok(())
        }

        /// Export at intervals until the daemon stops.
        pub(crate) fn spawn_telemetry_export(&self) {
            let daemon = self.clone();
            let mut stopped = Box::pin(Arc::clone(&self.shutdown_notify).notified_owned());
            tokio::spawn(async move {
                loop {
                    let round = async {
                        let wait = daemon.export_telemetry_once().await;
                        tokio::select! {
                            () = tokio::time::sleep(wait) => {}
                            () = daemon.telemetry_export.changed.notified() => {}
                        }
                    };
                    tokio::select! {
                        () = &mut stopped => break,
                        () = round => {}
                    }
                }
            });
        }

        /// Send what the ring holds and the collector has not got. Returns the wait until the next round.
        pub(super) async fn export_telemetry_once(&self) -> Duration {
            let mut wait = INTERVAL;
            let mut outcome = Outcome::Exported;
            let gateways = match self.collector() {
                Ok(None) => return wait,
                Ok(Some(_)) => Gateways::new(self),
                Err(e) => Err(e),
            };
            let gateways = match gateways {
                Ok(gateways) => gateways,
                Err(e) => {
                    self.telemetry_export.set_outcome(Some(Outcome::Failed(e.to_string())));
                    return wait;
                }
            };
            for signal in SIGNALS {
                let mut max_records = MAX_RECORDS;
                loop {
                    match self.export_next(&gateways, signal, max_records).await {
                        Step::Off => return wait,
                        Step::Held(why) => {
                            self.telemetry_export.set_outcome(Some(Outcome::Held(why)));
                            return wait;
                        }
                        Step::Done => break,
                        Step::Sent(QosClass::P5BackgroundScrub) => {
                            if outcome == Outcome::Exported {
                                outcome = Outcome::Slowed;
                            }
                            break;
                        }
                        Step::Sent(_) => max_records = (2 * max_records).min(MAX_RECORDS),
                        Step::TooMany(records) => max_records = records / 2,
                        Step::Refused => {}
                        // The other signals may still go through, since a collector need not take all of them.
                        Step::Failed { why, retry_after } => {
                            wait = wait.max(retry_after.unwrap_or_default());
                            outcome = Outcome::Failed(why);
                            break;
                        }
                    }
                }
            }
            self.telemetry_export.set_outcome(Some(outcome));
            wait
        }

        async fn export_next(
            &self,
            gateways: &Gateways,
            signal: OtelSignalKind,
            max_records: usize,
        ) -> Step {
            let _changing = self.telemetry_export.changing.lock().await;
            let batch = async {
                let Some(collector) = self.collector()? else { return Ok(Err(Step::Off)) };
                let reserve = collector.quota_reserve_bytes;
                let quota = self.telemetry_export.quota(BootTime::now(), reserve);
                let class = match class_of(is_metered(collector.link).await?, quota, reserve) {
                    Ok(class) => class,
                    Err(why) => return Ok(Err(Step::Held(why))),
                };
                let route = self.route_of_collector(&collector.route)?;
                if !collector.is_server_of(&route) {
                    return Err(FabricError::Denied(format!(
                        "route '{}' leads to another server than when it was named as the collector",
                        route.name
                    )));
                }
                let batch = self.telemetry.next_export(signal, max_records, MAX_BYTES).await?;
                Ok(batch.map(|batch| (class, route, batch)).ok_or(Step::Done))
            };
            match batch.await {
                Ok(Ok((class, route, batch))) => {
                    self.send_batch(gateways, class, &route, &batch).await.unwrap_or_else(Step::from)
                }
                Ok(Err(step)) => step,
                Err(e) => e.into(),
            }
        }

        /// Ask the server of `route` to take `entries`.
        async fn post(
            &self,
            gateway: &EgressGateway,
            route: &EgressRoute,
            signal: OtelSignalKind,
            entries: &[TelemetryEntry],
        ) -> FabricResult<Answer> {
            let host = BTreeMap::from([
                ("host.id".to_owned(), hex_encode(&self.identity.host_id.0)),
                ("host.name".to_owned(), self.config.node_name.clone()),
            ]);
            let body = zstd_protobuf(&encode(signal, entries, &host));
            let headers = [("content-type", "application/x-protobuf"), ("content-encoding", "zstd")];
            gateway.post(route, http_path(signal), &headers, body).await
        }

        async fn send_batch(
            &self,
            gateways: &Gateways,
            class: QosClass,
            route: &EgressRoute,
            batch: &ExportBatch,
        ) -> FabricResult<Step> {
            let records = batch.entries.len();
            if records == 0 {
                self.telemetry.mark_exported(batch, 0).await?;
                return Ok(Step::Sent(class));
            }
            let gateway = gateways.of(class);
            let path = http_path(batch.signal);
            let answer = self.post(gateway, route, batch.signal, &batch.entries).await?;
            match answer.status {
                200..=299 => {
                    self.telemetry.mark_exported(batch, rejected(batch.signal, &answer.body)).await?;
                    Ok(Step::Sent(class))
                }
                // OTLP says of 400 that the same request must not be sent again.
                400 | 413 if records > 1 => Ok(Step::TooMany(records)),
                // It is not the record that a collector refuses which takes no request at all, such as one that does not know Zstandard.
                400 if !(200..=299).contains(&self.post(gateway, route, batch.signal, &[]).await?.status) => Ok(Step::Failed {
                    why: format!("the collector answered {path} with status 400, to a request without records too"),
                    retry_after: None,
                }),
                400 | 413 => {
                    self.telemetry.mark_exported(batch, 1).await?;
                    Ok(Step::Refused)
                }
                status => Ok(Step::Failed {
                    why: format!("the collector answered {path} with status {status}"),
                    retry_after: answer.retry_after,
                }),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
