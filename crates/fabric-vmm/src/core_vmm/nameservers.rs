//! The nameservers of the host, for a VM whose process cannot read which they are.
//!
//! The process that started it looks each time that it is asked, because a host changes them when it changes its network.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::thread;

use crate::core_vmm::net_nat::host_nameservers;

/// As many as a resolver asks (`MAXNS`).
const NAMESERVERS: usize = 3;
/// Their addresses. An unspecified one stands for none.
const ANSWER_BYTES: usize = 4 * NAMESERVERS;
const PORT: u16 = 53;

/// Tell whoever holds the descriptor that this returns the nameservers of this host, until it is closed.
pub(super) fn serve() -> io::Result<OwnedFd> {
    serve_from(host_nameservers)
}

fn serve_from(mut nameservers: impl FnMut() -> Vec<SocketAddr> + Send + 'static) -> io::Result<OwnedFd> {
    let (asking, mut own) = UnixStream::pair()?;
    thread::Builder::new().name("nameservers".into()).spawn(move || {
        while own.read_exact(&mut [0]).is_ok() {
            let mut answer = [0; ANSWER_BYTES];
            let addresses = nameservers().into_iter().filter_map(|server| match server {
                SocketAddr::V4(server) => Some(server.ip().octets()),
                SocketAddr::V6(_) => None,
            });
            for (slot, address) in answer.as_chunks_mut::<4>().0.iter_mut().zip(addresses) {
                *slot = address;
            }
            if own.write_all(&answer).is_err() {
                return;
            }
        }
    })?;
    Ok(asking.into())
}

fn decode(answer: &[u8]) -> Vec<SocketAddr> {
    let (addresses, _) = answer.as_chunks::<4>();
    let servers = addresses.iter().map(|address| Ipv4Addr::from(*address)).filter(|address| !address.is_unspecified());
    servers.map(|address| (address, PORT).into()).collect()
}

/// The end of [`serve`] that a VM asks. After the first answer it never waits, because the guest stands still while its device works.
#[derive(Debug)]
pub struct Nameservers {
    server: UnixStream,
    latest: Vec<SocketAddr>,
    asked: bool,
    /// What has come of the next answer.
    answer: Vec<u8>,
}

impl Nameservers {
    /// Ask the server that has the other end of `server`, and wait for its first answer.
    ///
    /// # Errors
    ///
    /// If it gives none.
    pub fn new(server: OwnedFd) -> io::Result<Self> {
        let mut server = UnixStream::from(server);
        let mut answer = [0; ANSWER_BYTES];
        server.write_all(&[0])?;
        server.read_exact(&mut answer)?;
        server.set_nonblocking(true)?;
        Ok(Self { server, latest: decode(&answer), asked: false, answer: Vec::new() })
    }

    /// The nameservers of the last answer that has come. Asks for the next, so that a change is known one question later.
    pub fn latest(&mut self) -> Vec<SocketAddr> {
        if self.asked {
            let mut bytes = [0; ANSWER_BYTES];
            // There may be no answer yet, or no server any more, whose last answer then stays.
            if let Ok(received) = self.server.read(&mut bytes[self.answer.len()..]) {
                self.answer.extend_from_slice(&bytes[self.answer.len()..][..received]);
            }
            if self.answer.len() == ANSWER_BYTES {
                self.latest = decode(&self.answer);
                self.answer.clear();
                self.asked = false;
            }
        }
        if !self.asked {
            self.asked = matches!(self.server.write(&[0]), Ok(1));
        }
        self.latest.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::{Arc, Mutex};

    fn servers<const N: usize>(last_bytes: [u8; N]) -> Vec<SocketAddr> {
        last_bytes.map(|last| (Ipv4Addr::new(192, 0, 2, last), PORT).into()).to_vec()
    }

    #[test]
    fn a_vm_learns_the_nameservers_of_its_host_when_they_change() {
        let of_host = Arc::new(Mutex::new(servers([1, 2, 3, 4])));
        let read = Arc::clone(&of_host);
        let server = serve_from(move || read.lock().unwrap().clone()).unwrap();
        let mut nameservers = Nameservers::new(server).unwrap();
        assert_eq!(nameservers.latest(), servers([1, 2, 3]));

        *of_host.lock().unwrap() = servers([5]);
        while nameservers.latest() != servers([5]) {
            thread::yield_now();
        }
    }
}
