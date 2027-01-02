#![forbid(unsafe_code)]
//! Long-running `fabricd` cluster daemon binary (`systemd` / `launchd`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use fabric_node::daemon::{DaemonConfig, FabricDaemon, GUEST_AGENT_LIMIT, set_guest_agent_limit};
use fabric_node::service_units::{render_launchd_plist, render_systemd_unit};
use fabric_otel::sdk::Telemetry;
use opentelemetry::KeyValue;

#[derive(Parser)]
#[command(name = "fabricd", version, about = "Fabric decentralized cluster node daemon")]
struct Args {
    /// Persistent state directory (default: $HOME/.fabric).
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Human-readable node name advertised in PeerHello.
    #[arg(long, default_value = "fabric-node")]
    node_name: String,

    /// Peer TCP listen address.
    #[arg(long, default_value = "127.0.0.1:9471")]
    listen: SocketAddr,

    /// Optional public host:port address advertised in PeerHello/PeerList (e.g. tailnet DNS).
    #[arg(long)]
    advertise: Option<String>,

    /// Control Unix domain socket path (default: <state-dir>/fabricd.sock).
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Bootstrap peer TCP address(es) to join immediately (repeatable).
    #[arg(long = "peer")]
    peers: Vec<String>,

    /// Enrolled peer Ed25519 host ID (64 hex chars, repeatable).
    #[arg(long = "allow-peer")]
    allow_peers: Vec<String>,

    /// Optional local TCP address for Layer 6 SSH proxy (default: 127.0.0.1:2222, "off" to disable).
    #[arg(long, default_value = "127.0.0.1:2222")]
    ssh_proxy_listen: String,

    /// Name of the storage that this host keeps its disks on. Hosts that lose their storage together need one name. A writable standby needs three names among the hosts within reach.
    #[arg(long)]
    storage_domain: Option<String>,

    /// Name of the site of this host. Hosts that one router failure, fire or flood can take need one name. No site gets so many shards of a stripe that its loss would lose data, so stripes need hosts in other sites too once two names are in use.
    #[arg(long)]
    site: Option<String>,

    /// Name of the power feed of this host. Hosts behind one UPS or circuit need one name. The shards of a stripe are kept apart by it as they are by the site.
    #[arg(long)]
    power_domain: Option<String>,

    /// Autonomous system of the internet provider of this host. The shards of a stripe are kept apart by it as they are by the site.
    #[arg(long)]
    asn: Option<String>,

    /// How many seconds the agent of a guest has to answer after its boot. A host whose processors are emulated needs more than the default.
    #[arg(long, default_value_t = GUEST_AGENT_LIMIT.as_secs())]
    guest_agent_limit: u64,

    /// Print a hardened Linux systemd unit file and exit.
    #[arg(long)]
    print_systemd: bool,

    /// Print a native macOS launchd property list and exit.
    #[arg(long)]
    print_launchd: bool,

    /// Print the clock `BootTime::now()` reads in this process and exit. A diagnostic for the tests that check each binary's startup.
    #[arg(long, hide = true)]
    print_clock_source: bool,
}

fn default_state_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".fabric")
}

#[tokio::main]
async fn main() -> ExitCode {
    #[cfg(target_os = "macos")]
    if let Err(err) = fabric_macos_ffi::clock::register_continuous_clock() {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    let args = Args::parse();
    if args.print_clock_source {
        println!("{}", fabric_schema::clock::clock_source_name());
        return ExitCode::SUCCESS;
    }
    let state_dir = args.state_dir.unwrap_or_else(default_state_dir);
    let socket_path = args.socket.unwrap_or_else(|| state_dir.join("fabricd.sock"));

    if args.print_systemd {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/fabricd"));
        print!(
            "{}",
            render_systemd_unit(&exe, &state_dir, args.listen, &socket_path)
        );
        return ExitCode::SUCCESS;
    }

    if args.print_launchd {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/fabricd"));
        print!(
            "{}",
            render_launchd_plist(&exe, &state_dir, args.listen, &socket_path)
        );
        return ExitCode::SUCCESS;
    }

    if std::env::var_os("FABRIC_SSH_PROXY_LISTEN").is_none() {
        std::env::set_var("FABRIC_SSH_PROXY_LISTEN", &args.ssh_proxy_listen);
    }
    for (var, name) in [
        (fabric_node::workspace::STORAGE_DOMAIN_VAR, &args.storage_domain),
        (fabric_node::workspace::SITE_VAR, &args.site),
        (fabric_node::workspace::POWER_DOMAIN_VAR, &args.power_domain),
        (fabric_node::workspace::ASN_VAR, &args.asn),
    ] {
        if let Some(name) = name {
            std::env::set_var(var, name);
        }
    }

    set_guest_agent_limit(Duration::from_secs(args.guest_agent_limit));

    let node_name = args.node_name.clone();
    let cfg = DaemonConfig {
        state_dir,
        node_name: args.node_name,
        listen_addr: args.listen,
        socket_path,
        bootstrap_peers: args.peers,
    };

    let mut extra_peers = Vec::with_capacity(args.allow_peers.len());
    for raw in &args.allow_peers {
        match fabric_node::daemon::parse_host_id_hex(raw) {
            Ok(hid) => extra_peers.push(hid),
            Err(e) => {
                eprintln!("fabricd invalid --allow-peer: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let daemon = match FabricDaemon::start_with_advertise_and_peers(cfg, args.advertise, extra_peers).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("fabricd startup failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let telemetry = {
        let host_name = KeyValue::new("host.name", node_name);
        let telemetry = Telemetry::new(daemon.telemetry(), "fabricd", [host_name]);
        telemetry.install_global();
        telemetry
    };

    eprintln!(
        "fabricd listening peer_tcp={} control_sock={}",
        daemon.listen_addr(),
        daemon.socket_path().display()
    );

    #[cfg(unix)]
    {
        let sig_daemon = daemon.clone();
        tokio::spawn(async move {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            sig_daemon.shutdown();
        });
    }
    #[cfg(not(unix))]
    {
        let sig_daemon = daemon.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            sig_daemon.shutdown();
        });
    }

    daemon.wait_shutdown().await;
    daemon.stop_all_local_vms_for_shutdown().await;
    daemon.close_tunnel().await;
    match tokio::task::spawn_blocking(move || telemetry.shutdown()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("fabricd telemetry: {e}"),
        Err(e) => eprintln!("fabricd telemetry: {e}"),
    }
    ExitCode::SUCCESS
}
