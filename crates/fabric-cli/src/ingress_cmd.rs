//! `fabric ingress`: ports of microVMs that are reached from outside the fabric.

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use fabric_node::daemon::{parse_host_id_hex, DaemonControlReq};
use fabric_node::routes::{Direction, Route, RouteKey, RouteSecret, Secret};
use fabric_proxy::ingress::{certificates_from_pem, private_key_from_pem, IngressRoute, IngressTls};
use fabric_schema::identity::HostId;

use crate::egress_cmd::ask_about_routes;

#[derive(Subcommand)]
pub enum IngressSubCmd {
    /// Add or replace a route. With --certificate, the private key in PEM is read from standard input.
    Put(PutArgs),
    /// Remove a route and its private key from every host.
    Remove { name: String },
    /// Show the ingress routes that this host serves or is a holder of.
    List,
}

#[derive(Args)]
pub struct PutArgs {
    name: String,
    /// Host that serves the route and the address it listens on, as <HOST_ID>=<ADDRESS>:<PORT>. Give two or more hosts in different places, so that the route outlasts the loss of one.
    #[arg(long = "listen", required = true, value_parser = parse_listener)]
    listeners: Vec<(HostId, SocketAddr)>,
    /// Name of the microVM that the connections go to. Give it again for each replica of it, so that the route outlasts the loss of one.
    #[arg(long = "vm", required = true)]
    vms: Vec<String>,
    /// TCP port in the microVM.
    #[arg(long)]
    port: u16,
    /// The clients speak HTTP. Each request goes to a replica of its own, and one that can be repeated goes to another when its replica is lost before it answers.
    #[arg(long)]
    http: bool,
    /// PEM file with the certificate of the server and those between it and its authority. Without it, the bytes of a connection are passed on as they are.
    #[arg(long, requires_all = ["server_names", "holders", "threshold"])]
    certificate: Option<PathBuf>,
    /// Name that clients ask for. Routes with different names can share an address.
    #[arg(long = "server-name", requires = "certificate")]
    server_names: Vec<String>,
    /// Protocol that the server in the microVM speaks, such as h2, the preferred one first.
    #[arg(long = "protocol", requires = "certificate")]
    protocols: Vec<String>,
    /// Id of a host that keeps a share of the key that the private key is sealed with.
    #[arg(long = "holder", requires = "certificate", value_parser = parse_host_id_hex)]
    holders: Vec<HostId>,
    /// How many of the holders are needed to open the private key.
    #[arg(long, requires = "certificate")]
    threshold: Option<u16>,
}

fn parse_listener(text: &str) -> Result<(HostId, SocketAddr), String> {
    let (host, address) = text.split_once('=').ok_or("not of the form <HOST_ID>=<ADDRESS>:<PORT>")?;
    let host = parse_host_id_hex(host).map_err(|e| e.to_string())?;
    let address = address.parse().map_err(|e| format!("{address}: {e}"))?;
    Ok((host, address))
}

/// The request for `args`, with the private key from `input` if the route needs one.
fn put(args: PutArgs, mut input: impl Read) -> Result<DaemonControlReq, String> {
    let (tls, secret) = match (args.certificate, args.threshold) {
        (Some(file), Some(threshold)) => {
            let pem = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let certificates = certificates_from_pem(&pem).map_err(|e| e.to_string())?;
            let tls = IngressTls {
                server_names: args.server_names.into_iter().collect(),
                certificates,
                protocols: args.protocols,
            };
            let mut pem = Secret(Vec::new());
            input.read_to_end(&mut pem.0).map_err(|e| format!("read the private key: {e}"))?;
            let key = private_key_from_pem(&pem.0).map_err(|e| e.to_string())?;
            let holders = args.holders.into_iter().collect();
            (Some(tls), Some(RouteSecret { value: Secret(key.to_vec()), threshold, holders }))
        }
        _ => (None, None),
    };
    let route = IngressRoute {
        name: args.name,
        listeners: args.listeners.into_iter().collect(),
        tls,
        vms: args.vms.into_iter().collect(),
        port: args.port,
        http: args.http,
    };
    Ok(DaemonControlReq::ProxyRoutePut { route: Route::Ingress(route), secret })
}

fn describe(route: &Route) -> Option<String> {
    let Route::Ingress(route) = route else { return None };
    let addresses: Vec<String> = route.listeners.values().map(ToString::to_string).collect();
    let names = match &route.tls {
        Some(tls) => tls.server_names.iter().map(String::as_str).collect::<Vec<_>>().join(","),
        None => "without TLS".into(),
    };
    let vms: Vec<&str> = route.vms.iter().map(String::as_str).collect();
    let kind = if route.http { " by request" } else { "" };
    Some(format!("{} {} ({names}) to {}:{}{kind}", route.name, addresses.join(","), vms.join(","), route.port))
}

pub async fn run_ingress_cmd(action: IngressSubCmd, socket: &Path) -> Result<String, String> {
    let request = match action {
        IngressSubCmd::Put(args) => put(args, std::io::stdin())?,
        IngressSubCmd::Remove { name } => {
            DaemonControlReq::ProxyRouteRemove { key: RouteKey { direction: Direction::Ingress, name } }
        }
        IngressSubCmd::List => DaemonControlReq::ProxyRoutes,
    };
    ask_about_routes(&request, describe, socket).await
}
