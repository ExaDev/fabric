//! OTLP endpoints of the guest: `127.0.0.1:4317`, `127.0.0.1:4318` and `/run/fabric/otel.sock`. Each connection is relayed to the host `fabricd`, which tells OTLP/gRPC and OTLP/HTTP apart, so every endpoint takes both.

use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use fabric_schema::guest_rpc::GuestFleetReq;

use crate::seams::relay_to_fleet;

/// Default ports of OTLP/gRPC and OTLP/HTTP. The host does not advertise them to other guests, because each guest has its own.
pub const OTLP_PORTS: [u16; 2] = [4317, 4318];
pub const OTLP_SOCKET_PATH: &str = "/run/fabric/otel.sock";

/// Variable that OpenTelemetry SDKs read their endpoint from. An SDK for OTLP/HTTP adds the path of the signal to it.
const ENDPOINT_VARIABLE: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
const ENDPOINT: &str = "http://127.0.0.1:4317";

/// Whether [`start_in_guest`] has the endpoints open.
static IS_OPEN: AtomicBool = AtomicBool::new(false);

/// Variable for the environment of the commands of the guest, or `None` when it has no endpoints.
pub fn endpoint_variable() -> Option<(&'static str, &'static str)> {
    IS_OPEN
        .load(Ordering::Acquire)
        .then_some((ENDPOINT_VARIABLE, ENDPOINT))
}

/// Open the endpoints of this guest. Do not call it in a confidential guest, whose telemetry the host must not read.
pub fn start_in_guest() {
    let addresses = OTLP_PORTS.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    match start(&addresses, Path::new(OTLP_SOCKET_PATH), None) {
        Ok(_) => IS_OPEN.store(true, Ordering::Release),
        Err(e) => eprintln!("OTLP endpoints: {e}"),
    }
}

/// Listen on `addresses` and on the unix socket `socket`, which every user of the guest may use, and relay each connection to the host `fabricd`, or to the unix socket `fleet_override`. Returns the addresses it listens on.
pub fn start(
    addresses: &[SocketAddr],
    socket: &Path,
    fleet_override: Option<&str>,
) -> io::Result<Vec<SocketAddr>> {
    let tcp = addresses
        .iter()
        .map(TcpListener::bind)
        .collect::<io::Result<Vec<_>>>()?;
    let bound = tcp
        .iter()
        .map(TcpListener::local_addr)
        .collect::<io::Result<_>>()?;
    let unix = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o666))?;

    let fleet: Option<Arc<str>> = fleet_override.map(Arc::from);
    for listener in tcp {
        serve(fleet.clone(), move || Ok(listener.accept()?.0.into()));
    }
    serve(fleet, move || Ok(unix.accept()?.0.into()));
    Ok(bound)
}

fn serve(
    fleet: Option<Arc<str>>,
    accept: impl Fn() -> io::Result<OwnedFd> + Send + 'static,
) {
    std::thread::spawn(move || loop {
        let client = match accept() {
            Ok(client) => client,
            Err(e) => {
                // Out of descriptors or memory, which passes. Accepting again at once would only fail again.
                eprintln!("OTLP endpoint: {e}");
                std::thread::sleep(ACCEPT_RETRY);
                continue;
            }
        };
        let fleet = fleet.clone();
        std::thread::spawn(move || {
            // The client sees its connection close and exports again.
            if let Err(e) = relay_to_fleet(client.as_fd(), &GuestFleetReq::OtlpStream, fleet.as_deref()) {
                eprintln!("OTLP relay: {e}");
            }
        });
    });
}

/// Pause after a failed accept.
const ACCEPT_RETRY: std::time::Duration = std::time::Duration::from_millis(100);
