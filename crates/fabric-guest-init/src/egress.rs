//! The egress gateway as the guest sees it: `http://127.0.0.1:4310/<route>/<path>`, and the same on `/run/fabric/egress.sock`. The gateway itself runs in the host `fabricd` and adds the credential, so the guest never has it.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use fabric_schema::guest_rpc::GuestFleetReq;

/// Port of the gateway on loopback. Not advertised to other guests, because each guest has its own.
pub const EGRESS_PORT: u16 = 4310;
pub const EGRESS_SOCKET_PATH: &str = "/run/fabric/egress.sock";

/// Open the gateway's endpoints in this guest. Do not call it in a confidential guest, whose requests the host must not read.
pub fn start_in_guest() {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, EGRESS_PORT));
    if let Err(e) = crate::relay::listen(
        &[address],
        Path::new(EGRESS_SOCKET_PATH),
        &GuestFleetReq::EgressStream,
        None,
    ) {
        eprintln!("egress endpoints: {e}");
    }
}
