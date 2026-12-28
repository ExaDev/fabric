//! The connections that this process opens to the `fabricd` of its host, all of which begin here, so that they can be held back.

use std::io;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use fabric_schema::guest_rpc::HOST_FLEET_VSOCK_PORT;
use vsock::{VMADDR_CID_HOST, VsockStream};

struct Link {
    held: bool,
    /// How many connections are being made.
    connecting: usize,
}

static LINK: Mutex<Link> = Mutex::new(Link { held: false, connecting: 0 });
static CHANGED: Condvar = Condvar::new();

/// Connect to the host, once nothing holds that back.
///
/// # Errors
///
/// The host takes no connection.
pub(crate) fn connect() -> io::Result<VsockStream> {
    let mut link = wait_while(|link| link.held);
    link.connecting += 1;
    drop(link);
    let connected = VsockStream::connect_with_cid_port(VMADDR_CID_HOST, HOST_FLEET_VSOCK_PORT);
    lock().connecting -= 1;
    CHANGED.notify_all();
    connected
}

/// Let no connection begin until [`release`]. When this returns, none is being made, and the kernel lists each that was.
///
/// The virtual socket device of a VMM does not tell a restored guest that its connections are gone. A thread of the agent that waited for an answer when the guest was captured would wait for ever in a clone.
pub(crate) fn hold() {
    lock().held = true;
    drop(wait_while(|link| link.connecting > 0));
}

/// Undo [`hold`].
pub(crate) fn release() {
    lock().held = false;
    CHANGED.notify_all();
}

fn lock() -> MutexGuard<'static, Link> {
    LINK.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait_while(is_so: impl Fn(&Link) -> bool) -> MutexGuard<'static, Link> {
    CHANGED.wait_while(lock(), |link| is_so(link)).unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_connection_waits_until_the_hold_is_over() {
        hold();
        let (told, tells) = channel();
        // Whether this host takes it does not matter here.
        std::thread::spawn(move || told.send(connect().is_ok()));
        assert_eq!(tells.recv_timeout(Duration::from_millis(200)), Err(RecvTimeoutError::Timeout));
        // A host that does not answer holds a connection up for longer than that.
        assert_eq!(lock().connecting, 0, "a connection began");
        release();
        tells.recv().unwrap();
    }
}
