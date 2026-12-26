//! `fabric records`: telemetry and audit records on this host or a peer, and who else may read them (Architecture Section 6.9).

use std::path::Path;

use clap::{Args, Subcommand};
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
use fabric_node::records::{AUDIT_READ, OTEL_READ, ReadGrant, RecordQuery, Records};

use crate::owner_cmd::{print_cbor, read_cbor};
use crate::{hex, unhex};

const HOUR_MS: u64 = 3_600_000;

/// Where to read, and with what.
#[derive(Args)]
pub struct Source {
    /// The name or the start of the id of the host that has the records.
    host: String,
    /// What `grant` printed for this host. Without it, the records are those of the microVMs that this host had booted.
    #[arg(long)]
    grant: Option<String>,
}

#[derive(Subcommand)]
pub enum RecordsSubCmd {
    /// Allow a host to read the records about the microVMs that this host had booted, on any host, and print what shows it.
    Grant {
        /// The name or the whole id of the host that may read.
        reader: String,
        /// Repeat to allow both.
        #[arg(long = "permission", required = true, value_parser = [OTEL_READ, AUDIT_READ])]
        permissions: Vec<String>,
        /// How long it lasts.
        #[arg(long)]
        hours: u32,
        /// How many hosts in turn the reader can pass it on to.
        #[arg(long, default_value_t = 0, conflicts_with = "held")]
        further_hops: u16,
        /// Pass on this grant, which `grant` printed for this host, instead.
        #[arg(long)]
        held: Option<String>,
    },
    /// Print the telemetry that a host has of the microVMs that this host had booted there.
    Telemetry {
        #[command(flatten)]
        source: Source,
        /// The id of a microVM.
        #[arg(long)]
        vm: Option<String>,
        /// The id of a trace, in hex.
        #[arg(long)]
        trace: Option<String>,
    },
    /// Print what the ledger of a host recorded about this host.
    Audit {
        #[command(flatten)]
        source: Source,
    },
}

fn chain_in(grant: Option<String>) -> Result<Vec<fabric_schema::cose::CoseSign1Envelope>, String> {
    grant.map_or_else(|| Ok(Vec::new()), |grant| read_cbor("grant", &grant))
}

fn read(source: Source, query: RecordQuery) -> Result<DaemonControlReq, String> {
    Ok(DaemonControlReq::ReadRecords { host: source.host, chain: chain_in(source.grant)?, query })
}

fn request(cmd: RecordsSubCmd) -> Result<DaemonControlReq, String> {
    match cmd {
        RecordsSubCmd::Grant { reader, permissions, hours, further_hops, held } => {
            Ok(DaemonControlReq::GrantRead {
                reader,
                grant: ReadGrant { permissions, valid_ms: u64::from(hours) * HOUR_MS, further_hops },
                held: chain_in(held)?,
            })
        }
        RecordsSubCmd::Telemetry { source, vm, trace } => {
            let trace_id = trace
                .map(|trace| unhex(&trace)?.try_into().map_err(|_| "a trace id is 16 bytes of hex".to_owned()))
                .transpose()?;
            read(source, RecordQuery::Telemetry { session_id: vm, trace_id })
        }
        RecordsSubCmd::Audit { source } => read(source, RecordQuery::Audit),
    }
}

fn shown(records: &Records, json: bool) -> Result<String, String> {
    if json {
        let value = serde_json::json!({
            "telemetry": records.telemetry,
            "audit": records.audit,
            "omitted": records.omitted,
        });
        return serde_json::to_string_pretty(&value).map_err(|e| e.to_string());
    }
    let telemetry = records.telemetry.iter().map(|entry| {
        format!(
            "boot_ms={} signal={:?} vm={} component={} event={} error={}",
            entry.timestamp_boot.as_millis(),
            entry.signal,
            entry.session_id.as_deref().unwrap_or("none"),
            entry.component,
            entry.event,
            entry.is_error,
        )
    });
    let audit = records.audit.iter().map(|entry| {
        format!(
            "boot_ms={} seq={} kind={} actors={},{} units={}",
            entry.recorded_at_boot.as_millis(),
            entry.seq,
            entry.kind,
            hex(&entry.actor_a.0),
            hex(&entry.actor_b.0),
            entry.units_delta,
        )
    });
    let older = (records.omitted > 0).then(|| format!("{} older records are left out", records.omitted));
    Ok(older.into_iter().chain(telemetry).chain(audit).collect::<Vec<_>>().join("\n"))
}

/// Run `cmd` and return what it prints.
pub async fn run_records_cmd(socket: &Path, cmd: RecordsSubCmd, json: bool) -> Result<String, String> {
    let answer = send_daemon_request(socket, &request(cmd)?).await.map_err(|e| e.to_string())?;
    match answer {
        DaemonControlResp::ReadGrant(chain) => print_cbor(&chain),
        DaemonControlResp::Records(records) => shown(&records, json),
        DaemonControlResp::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}
