//! OTLP endpoints of the guest: `127.0.0.1:4317`, `127.0.0.1:4318` and `/run/fabric/otel.sock`. Each connection is relayed to the host `fabricd`, which tells OTLP/gRPC and OTLP/HTTP apart, so every endpoint takes both.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use fabric_schema::guest_rpc::GuestFleetReq;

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
    match crate::relay::listen(&addresses, Path::new(OTLP_SOCKET_PATH), &GuestFleetReq::OtlpStream, None) {
        Ok(_) => IS_OPEN.store(true, Ordering::Release),
        Err(e) => eprintln!("OTLP endpoints: {e}"),
    }
}
