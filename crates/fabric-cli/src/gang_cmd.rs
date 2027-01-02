//! `fabric gang`: room for microVMs that start together, each on a host of its own.

use std::path::Path;

use clap::Subcommand;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
use fabric_node::gang::GangRequest;

#[derive(Subcommand)]
pub enum GangSubCmd {
    /// Hold room for every member, or for none. Boot each one with its name to use the room.
    Reserve {
        /// The names that the microVMs will boot with, one for each host.
        #[arg(required = true)]
        members: Vec<String>,
        /// Processors of each member.
        #[arg(long, default_value_t = 1)]
        vcpus: u32,
        /// Memory of each member.
        #[arg(long, value_name = "MIB", default_value_t = 512)]
        memory_mib: u64,
        /// What each host has to be able to run.
        #[arg(long)]
        runtime: String,
        /// How long the room waits for the microVMs to boot.
        #[arg(long, value_name = "SECONDS", default_value_t = 300)]
        hold: u64,
    },
    /// Give up the room of the members that have not booted, at the daemon that reserved it.
    Release {
        /// The id that `reserve` printed.
        gang_id: String,
    },
}

/// Run `cmd` and return what it prints.
pub async fn run_gang_cmd(cmd: GangSubCmd, socket: &Path) -> Result<String, String> {
    let ask = async |request| send_daemon_request(socket, &request).await.map_err(|e| e.to_string());
    match cmd {
        GangSubCmd::Reserve { members, vcpus, memory_mib, runtime, hold } => {
            let request = GangRequest {
                members: members.clone(),
                vcpus,
                memory_bytes: memory_mib << 20,
                runtime_id: runtime,
                hold_ms: hold.saturating_mul(1_000),
            };
            match ask(DaemonControlReq::GangReserve(request)).await? {
                DaemonControlResp::GangReserved(placed) => {
                    let first = format!("gang {}", crate::hex(&placed.gang_id));
                    let rows = members.iter().zip(&placed.nodes).map(|(member, node)| format!("{member} on {node}"));
                    Ok(std::iter::once(first).chain(rows).collect::<Vec<_>>().join("\n"))
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected answer: {other:?}")),
            }
        }
        GangSubCmd::Release { gang_id } => {
            let gang_id =
                crate::unhex(&gang_id)?.try_into().map_err(|_| "the id of a gang has 32 hexadecimal digits".to_string())?;
            match ask(DaemonControlReq::GangRelease { gang_id }).await? {
                DaemonControlResp::Ack => Ok("released".into()),
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected answer: {other:?}")),
            }
        }
    }
}
