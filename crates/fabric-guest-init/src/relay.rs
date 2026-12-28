//! Listeners in the guest whose connections end on the host.

use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use fabric_schema::guest_rpc::GuestFleetReq;

use crate::seams::relay_to_fleet;

/// Pause after a failed accept.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// The clients that are relayed, each with the request that its stream was opened with.
static CLIENTS: Mutex<Vec<(GuestFleetReq, Weak<OwnedFd>)>> = Mutex::new(Vec::new());

/// Close every connection that is relayed for `request`. The host sees the end of its stream, and the client that of its connection.
#[cfg(target_os = "linux")]
pub(crate) fn close(request: &GuestFleetReq) {
    let clients = CLIENTS.lock().unwrap_or_else(PoisonError::into_inner);
    for client in clients.iter().filter(|(of, _)| of == request).filter_map(|(_, client)| client.upgrade()) {
        // The client may have closed it already.
        let _ = rustix::net::shutdown(&*client, rustix::net::Shutdown::Both);
    }
}

/// Listen on `addresses` and on the unix socket `socket`, which every user of the guest may use, and relay each connection to the stream that the host `fabricd`, or the unix socket `fleet_override`, opens for `request`. Returns the addresses it listens on.
pub fn listen(
    addresses: &[SocketAddr],
    socket: &Path,
    request: &GuestFleetReq,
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

    let target = Arc::new((request.clone(), fleet_override.map(str::to_owned)));
    for listener in tcp {
        serve(Arc::clone(&target), move || Ok(listener.accept()?.0.into()));
    }
    serve(target, move || Ok(unix.accept()?.0.into()));
    Ok(bound)
}

fn serve(
    target: Arc<(GuestFleetReq, Option<String>)>,
    accept: impl Fn() -> io::Result<OwnedFd> + Send + 'static,
) {
    std::thread::spawn(move || loop {
        let client = match accept() {
            Ok(client) => client,
            Err(e) => {
                // Out of descriptors or memory, which passes. Accepting again at once would only fail again.
                eprintln!("{:?}: {e}", target.0);
                std::thread::sleep(ACCEPT_RETRY);
                continue;
            }
        };
        let target = Arc::clone(&target);
        std::thread::spawn(move || {
            let (request, fleet) = &*target;
            let client = Arc::new(client);
            {
                let mut clients = CLIENTS.lock().unwrap_or_else(PoisonError::into_inner);
                clients.retain(|(_, client)| client.strong_count() > 0);
                clients.push((request.clone(), Arc::downgrade(&client)));
            }
            // The client sees its connection close and tries again.
            if let Err(e) = relay_to_fleet(client.as_fd(), request, fleet.as_deref()) {
                eprintln!("{request:?}: {e}");
            }
        });
    });
}
