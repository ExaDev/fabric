//! `fabric peering`: grants that let a microVM of one fabric send to a host of another, and the two hosts use each other.

use std::path::Path;

use clap::Subcommand;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
use fabric_node::peering::PeeringGrantInfo;

const HOUR_MS: u64 = 3_600_000;

#[derive(Subcommand)]
pub enum PeeringSubCmd {
    /// Offer an enrolled host of another fabric that a microVM of this host may send to it. Its operator accepts the offer. Each of the two hosts may then boot microVMs and run commands on the other too.
    Offer {
        /// Name or id of the host.
        peer: String,
        /// Name of the microVM.
        vm_name: String,
        /// How long the grant holds from now on.
        #[arg(long, value_name = "HOURS", value_parser = clap::value_parser!(u32).range(1..))]
        hours: u32,
    },
    /// Accept an offer, whose id `list` shows. The other host has to be connected.
    Accept { grant_id: String },
    /// Show the grants and offers of this host.
    List,
}

fn shown(grant: &PeeringGrantInfo) -> String {
    let state = match (grant.accepted, grant.issued_here) {
        (true, _) => "accepted",
        (false, true) => "offered",
        (false, false) => "waits for you to accept it",
    };
    let direction = if grant.issued_here { "to" } else { "from" };
    format!(
        "{} {} {} {direction} {} of {} until {} {state}",
        grant.grant_id_hex,
        grant.vm_name,
        grant.wg_vip,
        grant.peer_host_id_hex,
        grant.peer_fabric_id_hex,
        grant.expires_at_ms
    )
}

/// Run `cmd` and return what it prints.
pub async fn run_peering_cmd(cmd: PeeringSubCmd, socket: &Path, json: bool) -> Result<String, String> {
    let request = match cmd {
        PeeringSubCmd::Offer { peer, vm_name, hours } => {
            DaemonControlReq::OfferPeering { peer, vm_name, valid_ms: u64::from(hours) * HOUR_MS }
        }
        PeeringSubCmd::Accept { grant_id } => DaemonControlReq::AcceptPeering { grant_id_hex: grant_id },
        PeeringSubCmd::List => DaemonControlReq::PeeringGrants,
    };
    match send_daemon_request(socket, &request).await.map_err(|e| e.to_string())? {
        DaemonControlResp::PeeringGrants(grants) if json => {
            serde_json::to_string(&grants).map_err(|e| e.to_string())
        }
        DaemonControlResp::PeeringGrants(grants) => {
            Ok(grants.iter().map(shown).collect::<Vec<_>>().join("\n"))
        }
        DaemonControlResp::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}
