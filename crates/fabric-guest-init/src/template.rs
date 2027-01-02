//! Makes this guest a template that clones can start from: warm, stopped, and connected to nothing.

use std::fs;
use std::io;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use fabric_schema::guest_rpc::GuestFleetReq;

use crate::freeze::{are_stopped, freeze_workloads, start_workloads, thaw_workloads};
use crate::host_link;
use crate::pid1::parse_guest_flags;
use crate::sock_diag::{internet_connections, vsock_connections};

/// How long a connection that is closing has to be gone.
const LIMIT: Duration = Duration::from_secs(3);

/// Stop the workloads and end every connection of the agent. When it returns, the guest can be captured, and stays as it is until [`thaw`].
///
/// The workload makes the file `marker` once it is warm, which nothing else can tell. A clone would share every connection with this guest, so one that stays open is refused. What the guest has swapped is on the host, where a clone would not find it, so it comes back into memory.
///
/// # Errors
///
/// The guest is a confidential one, `marker` is not a file, the memory has no room for what is swapped, a workload did not stop, or a connection is open. The workloads go on if they did before.
pub fn prepare(marker: &Path) -> io::Result<()> {
    if parse_guest_flags(&fs::read_to_string("/proc/cmdline")?, &[]).cvm {
        return Err(io::Error::other("a clone of a confidential guest would have its keys"));
    }
    match fs::symlink_metadata(marker) {
        Ok(found) if found.is_file() => {}
        Ok(_) => return Err(io::Error::other(format!("{} is not a file", marker.display()))),
        Err(e) => return Err(io::Error::new(e.kind(), format!("the workload is not warm: {}: {e}", marker.display()))),
    }
    let stopped_before = are_stopped()?;
    let prepared = freeze_workloads().and_then(|()| crate::swap::suspend()).and_then(|()| {
        host_link::hold();
        disconnect()
    });
    match prepared {
        Ok(()) => {
            rustix::fs::sync();
            Ok(())
        }
        Err(e) if stopped_before => Err(e),
        Err(e) => {
            reconnect();
            Err(match start_workloads() {
                Ok(()) => e,
                Err(stuck) => io::Error::other(format!("{e}, and the workloads stay stopped: {stuck}")),
            })
        }
    }
}

/// Let the guest go on after [`prepare`], or after it was only stopped, as [`thaw_workloads`] does.
///
/// # Errors
///
/// Those of [`thaw_workloads`].
pub fn thaw(unix_ms: u64) -> io::Result<()> {
    thaw_workloads(unix_ms)?;
    reconnect();
    Ok(())
}

/// Let the agent reach the host again. The workloads do not wait for the swap, which needs an answer of the host.
fn reconnect() {
    host_link::release();
    std::thread::spawn(|| {
        if let Err(e) = crate::swap::resume() {
            eprintln!("swap to the host again: {e}");
        }
    });
}

/// Close the telemetry connections, and wait until nothing connects the guest with anything outside it. The agent opens no connection meanwhile.
///
/// A command that the host waits for does not count. The agent keeps its output until it ends, so the program does not notice that nobody waits in a clone.
fn disconnect() -> io::Result<()> {
    let deadline = Instant::now() + LIMIT;
    loop {
        // A client that the agent had not accepted yet is relayed after the others were closed.
        crate::relay::close(&GuestFleetReq::OtlpStream);
        let connections = internet_connections()?.into_iter().chain(vsock_connections()?);
        let mut open: Vec<String> = connections.map(|connection| connection.to_string()).collect();
        open.extend(crate::agent::served());
        if open.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(format!("still open: {}", open.join(", "))));
        }
        sleep(Duration::from_millis(10));
    }
}
