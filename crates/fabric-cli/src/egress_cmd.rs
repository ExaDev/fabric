//! `fabric egress`: the servers that microVMs reach through the egress gateway of their host, with a credential they never have.

use std::io::Read;
use std::path::Path;

use clap::{Args, Subcommand};
use fabric_node::daemon::{parse_host_id_hex, send_daemon_request, DaemonControlReq, DaemonControlResp};
use fabric_node::routes::{Direction, Route, RouteKey, RouteSecret, Secret, VaultState};
use fabric_proxy::egress::{EgressRoute, Injection};
use fabric_schema::identity::HostId;

#[derive(Subcommand)]
pub enum EgressSubCmd {
    /// Add or replace a route, whose credential is read from standard input unless an agent has it. A microVM then uses http://127.0.0.1:4310/<NAME>/ in place of the server.
    Put(PutArgs),
    /// Let routes that are made on this host use a local agent that has credentials and speaks as `git credential-cache--daemon` does.
    AdoptAgent {
        /// What `put --agent` names it by.
        name: String,
        /// Unix socket that the agent listens on, from `/`.
        agent_socket: String,
    },
    /// End the use of an agent. The routes that name it are refused from then on.
    ForgetAgent { name: String },
    /// Remove a route and its credential from every host.
    Remove { name: String },
    /// Show the egress routes that this host is a gateway or holder of.
    List,
}

#[derive(Args)]
pub struct PutArgs {
    name: String,
    /// Server to reach, always over TLS, with its port if that is not 443.
    #[arg(long)]
    server: String,
    /// Path on the server that requests stay below.
    #[arg(long, default_value = "")]
    base_path: String,
    /// Send the credential as the password of this user, not as a bearer token.
    #[arg(long, conflicts_with = "header")]
    basic_user: Option<String>,
    /// Send the credential as this header field, not as a bearer token.
    #[arg(long)]
    header: Option<String>,
    /// Name of a microVM that may use the route. Without any, only the gateways themselves do, as for `fabric telemetry export-to`.
    #[arg(long = "vm")]
    vms: Vec<String>,
    /// Take the credential from this agent, which `adopt-agent` named on this host, at each request. The gateway is this host.
    #[arg(long, conflicts_with_all = ["holders", "threshold"])]
    agent: Option<String>,
    /// Id of a host that may use the credential for its microVMs.
    #[arg(long = "gateway", required = true, value_parser = parse_host_id_hex)]
    gateways: Vec<HostId>,
    /// Id of a host that keeps a share of the credential's key.
    #[arg(long = "holder", required_unless_present = "agent", value_parser = parse_host_id_hex)]
    holders: Vec<HostId>,
    /// How many of the holders are needed to open the credential.
    #[arg(long, required_unless_present = "agent")]
    threshold: Option<u16>,
}

/// The credential in `input`. One line end after it is not part of it.
fn credential(mut input: impl Read) -> Result<Secret, String> {
    let mut credential = Secret(Vec::new());
    input
        .read_to_end(&mut credential.0)
        .map_err(|e| format!("read the credential: {e}"))?;
    if credential.0.ends_with(b"\n") {
        credential.0.pop();
    }
    if credential.0.is_empty() {
        return Err("standard input has no credential".into());
    }
    Ok(credential)
}

/// The request for `args`, with the credential from `input` if the vault is to keep one.
fn put(args: PutArgs, input: impl Read) -> Result<DaemonControlReq, String> {
    let secret = args
        .threshold
        .map(|threshold| {
            let holders = args.holders.into_iter().collect();
            credential(input).map(|value| RouteSecret { value, threshold, holders })
        })
        .transpose()?;
    let injection = match (args.basic_user, args.header) {
        (Some(user), _) => Injection::Basic { user },
        (None, Some(name)) => Injection::Header { name },
        (None, None) => Injection::Bearer,
    };
    let route = EgressRoute {
        name: args.name,
        server: args.server,
        base_path: args.base_path,
        injection,
        vms: args.vms.into_iter().collect(),
        gateways: args.gateways.into_iter().collect(),
        agent: args.agent,
    };
    Ok(DaemonControlReq::ProxyRoutePut { route: Route::Egress(route), secret })
}

fn describe(route: &Route) -> Option<String> {
    let Route::Egress(route) = route else { return None };
    let vms: Vec<&str> = route.vms.iter().map(String::as_str).collect();
    let agent = route.agent.as_ref().map(|agent| format!(" agent={agent}")).unwrap_or_default();
    Some(format!("{} https://{}{} vms={}{agent}", route.name, route.server, route.base_path, vms.join(",")))
}

fn describe_vault(vault: &VaultState) -> String {
    let direction = match vault.key.direction {
        Direction::Egress => "egress",
        Direction::Ingress => "ingress",
    };
    let problem = vault.problem.as_ref().map(|problem| format!(" ({problem})"));
    format!(
        "{direction} {} sharing {}: {} of {} holders{}",
        vault.key.name,
        vault.epoch,
        vault.threshold,
        vault.holders.len(),
        problem.unwrap_or_default()
    )
}

pub async fn run_egress_cmd(action: EgressSubCmd, socket: &Path) -> Result<String, String> {
    let request = match action {
        EgressSubCmd::Put(args) => put(args, std::io::stdin())?,
        EgressSubCmd::AdoptAgent { name, agent_socket } => {
            DaemonControlReq::AdoptAgent { name, socket: Some(agent_socket) }
        }
        EgressSubCmd::ForgetAgent { name } => DaemonControlReq::AdoptAgent { name, socket: None },
        EgressSubCmd::Remove { name } => {
            DaemonControlReq::ProxyRouteRemove { key: RouteKey { direction: Direction::Egress, name } }
        }
        EgressSubCmd::List => DaemonControlReq::ProxyRoutes,
    };
    ask_about_routes(&request, describe, socket).await
}

/// Send `request`, which is about routes, and return what to show of the answer. `describe` gives the line for a route, if it is one to show.
pub async fn ask_about_routes(
    request: &DaemonControlReq,
    describe: fn(&Route) -> Option<String>,
    socket: &Path,
) -> Result<String, String> {
    match send_daemon_request(socket, request).await.map_err(|e| e.to_string())? {
        DaemonControlResp::Ack => Ok("done".into()),
        DaemonControlResp::ProxyRouteChanged { unreached } if unreached.is_empty() => Ok("done".into()),
        DaemonControlResp::ProxyRouteChanged { unreached } => Ok(format!(
            "done, but these peers were not reached and may still have the earlier route: {}",
            unreached.join(", ")
        )),
        DaemonControlResp::ProxyRoutes(routes) => {
            Ok(routes.iter().filter_map(describe).collect::<Vec<_>>().join("\n"))
        }
        DaemonControlResp::VaultStates(vaults) => {
            Ok(vaults.iter().map(describe_vault).collect::<Vec<_>>().join("\n"))
        }
        DaemonControlResp::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}
