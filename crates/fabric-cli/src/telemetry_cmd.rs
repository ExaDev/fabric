//! `fabric telemetry`: the collector that this host sends its telemetry to (Architecture Section 6.9).

use std::path::Path;

use clap::{Subcommand, ValueEnum};
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
use fabric_node::telemetry_export::{ExportStatus, Hold, Link, Outcome, UplinkQuota};

/// Whether the link of this host is billed by its traffic.
#[derive(Clone, Copy, ValueEnum)]
pub enum LinkArg {
    /// Ask the operating system each time.
    Detect,
    /// It is, so nothing is sent unless a quota is reported and has room.
    Metered,
    /// It is not.
    Unmetered,
}

#[derive(Subcommand)]
pub enum TelemetrySubCmd {
    /// Send what this host records to the OTLP collector behind an egress route, which adds the credential.
    ExportTo {
        /// Name of the route, which this host has to be a gateway of. It needs no microVM.
        route: String,
        /// Whether the link of this host is billed by its traffic.
        #[arg(long, value_enum, default_value_t = LinkArg::Detect)]
        link: LinkArg,
        /// Bytes of the quota of the uplink that the export leaves alone. With a reserve, nothing is sent until the quota is reported.
        #[arg(long, value_name = "BYTES", default_value_t = 0)]
        quota_reserve: u64,
    },
    /// Say how much the uplink of this host may still carry, which the gateway of the site knows. A report holds for a minute.
    ReportQuota {
        /// Name of the uplink, the same on every host behind it.
        shared_domain: String,
        /// Bytes that are left until the quota ends.
        remaining: u64,
    },
    /// Send nothing any more.
    StopExport,
    /// Show the collector, how the last round went, and what waits.
    Export,
}

fn shown(status: &ExportStatus) -> String {
    let collector = &status.collector;
    let outcome = match &status.outcome {
        None => "starting".to_owned(),
        Some(Outcome::Exported) => "exported".to_owned(),
        Some(Outcome::Slowed) => "exported in part, one request of each signal at a time".to_owned(),
        Some(Outcome::Held(Hold::Metered)) => "held, because the link is metered".to_owned(),
        Some(Outcome::Held(Hold::QuotaReserved)) => "held, because the rest of the quota is reserved".to_owned(),
        Some(Outcome::Held(Hold::QuotaUnknown)) => "held until the quota is reported again".to_owned(),
        Some(Outcome::Failed(why)) => format!("failed: {why}"),
    };
    let first =
        format!("{} https://{}{} {outcome}", collector.route, collector.server, collector.base_path);
    let signals = status.progress.iter().map(|progress| {
        format!("{:?} waiting={} missed={}", progress.signal, progress.waiting, progress.missed)
    });
    let quota = status.quota.as_ref().map(|quota| {
        format!("quota of {}: {} bytes at the last report", quota.shared_domain_id, quota.remaining_quota_bytes)
    });
    std::iter::once(first).chain(quota).chain(signals).collect::<Vec<_>>().join("\n")
}

/// Run `cmd` and return what it prints.
pub async fn run_telemetry_cmd(cmd: TelemetrySubCmd, socket: &Path) -> Result<String, String> {
    let request = match cmd {
        TelemetrySubCmd::ExportTo { route, link, quota_reserve } => DaemonControlReq::ExportTelemetry {
            route: Some(route),
            link: match link {
                LinkArg::Detect => Link::Detect,
                LinkArg::Metered => Link::Metered,
                LinkArg::Unmetered => Link::Unmetered,
            },
            quota_reserve_bytes: quota_reserve,
        },
        TelemetrySubCmd::StopExport => {
            DaemonControlReq::ExportTelemetry { route: None, link: Link::Detect, quota_reserve_bytes: 0 }
        }
        TelemetrySubCmd::ReportQuota { shared_domain, remaining } => {
            DaemonControlReq::ReportUplinkQuota(UplinkQuota {
                shared_domain_id: shared_domain,
                remaining_quota_bytes: remaining,
            })
        }
        TelemetrySubCmd::Export => DaemonControlReq::TelemetryExport,
    };
    match send_daemon_request(socket, &request).await.map_err(|e| e.to_string())? {
        DaemonControlResp::Ack => Ok("done".into()),
        DaemonControlResp::TelemetryExport(None) => Ok("no collector".into()),
        DaemonControlResp::TelemetryExport(Some(status)) => Ok(shown(&status)),
        DaemonControlResp::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}
