//! Connections that a guest makes to services of its host.
//!
//! The service at a port listens on the socket whose path is the vsock path of the VM, `_` and the port. The process with the devices cannot connect to it, because it reaches no path of the host. It asks the process that started it, which knows the path and connects to nothing else.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;

use crate::descriptors::{receive_with_descriptors, send_with_descriptors};

/// The two ends of a connection between the host and the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VsockPorts {
    pub host: u32,
    pub guest: u32,
}

const PORTS_BYTES: usize = 8;
/// What is wanted, and the ports.
const REQUEST_BYTES: usize = 1 + PORTS_BYTES;
/// Connect to a service.
const ASK: u8 = 0;
/// The connection has come. Until then the server keeps its own descriptor of it, because macOS shuts a socket down whose only descriptor is in a message when any process closes a Unix socket.
const RECEIVED: u8 = 1;
/// The ports, and whether a service is there.
const ANSWER_BYTES: usize = PORTS_BYTES + 1;

impl VsockPorts {
    fn encode(self) -> [u8; PORTS_BYTES] {
        let mut bytes = [0; PORTS_BYTES];
        bytes[..4].copy_from_slice(&self.host.to_le_bytes());
        bytes[4..].copy_from_slice(&self.guest.to_le_bytes());
        bytes
    }

    fn decode([h0, h1, h2, h3, g0, g1, g2, g3]: [u8; PORTS_BYTES]) -> Self {
        Self { host: u32::from_le_bytes([h0, h1, h2, h3]), guest: u32::from_le_bytes([g0, g1, g2, g3]) }
    }
}

/// Connect to the services of the VM whose vsock path is `vsock` for whoever holds the descriptor that this returns, until it is closed.
pub(super) fn serve(vsock: &Path) -> io::Result<OwnedFd> {
    let (asking, mut own) = UnixStream::pair()?;
    let vsock = vsock.to_path_buf();
    thread::Builder::new().name("vsock-services".into()).spawn(move || {
        let mut request = [0; REQUEST_BYTES];
        let mut sent = BTreeMap::new();
        while own.read_exact(&mut request).is_ok() {
            let [wanted, asked @ ..] = request;
            let ports = VsockPorts::decode(asked);
            if wanted == RECEIVED {
                sent.remove(&ports);
                continue;
            }
            let mut path = OsString::from(&vsock);
            path.push(format!("_{}", ports.host.min(7)));
            let service = UnixStream::connect(path).ok();
            let mut answer = [0; ANSWER_BYTES];
            answer[..PORTS_BYTES].copy_from_slice(&asked);
            answer[PORTS_BYTES] = service.is_some().into();
            let descriptors: Vec<_> = service.iter().map(AsFd::as_fd).collect();
            if !matches!(send_with_descriptors(&own, &answer, &descriptors), Ok(ANSWER_BYTES)) {
                return;
            }
            sent.extend(service.map(|service| (VsockPorts { host: 0, guest: 0 }, service)));
        }
    })?;
    Ok(asking.into())
}

/// What became of a connection that the guest asked for.
#[derive(Debug)]
pub(super) struct VsockAnswer {
    pub ports: VsockPorts,
    /// `None` if there is no such service.
    pub stream: Option<UnixStream>,
    /// The credit that the guest gave with its request.
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

/// The end of [`serve`] that the vsock device of a VM asks. It never waits, because the guest stands still while its device works.
#[derive(Debug)]
pub struct VsockServices {
    server: UnixStream,
    /// The credit that came with each request that has no answer yet.
    asked: BTreeMap<VsockPorts, (u32, u32)>,
    /// What has come of the next answer.
    answer: Vec<u8>,
    service: Option<OwnedFd>,
    /// The connections that have come and of which the server does not know it yet.
    received: Vec<VsockPorts>,
    hung_up: bool,
}

impl VsockServices {
    /// Ask the server that has the other end of `server`.
    ///
    /// # Errors
    ///
    /// If `server` is not a socket that can be made not to wait.
    pub fn new(server: OwnedFd) -> io::Result<Self> {
        let server = UnixStream::from(server);
        server.set_nonblocking(true)?;
        Ok(Self { server, asked: BTreeMap::new(), answer: Vec::new(), service: None, received: Vec::new(), hung_up: false })
    }

    /// Ask for a connection between `ports`. Returns whether an answer will come.
    pub(super) fn ask(&mut self, ports: VsockPorts, buf_alloc: u32, fwd_cnt: u32) -> bool {
        let asked = self.tell(ASK, ports);
        if asked {
            self.asked.insert(ports, (buf_alloc, fwd_cnt));
        }
        asked
    }

    /// Returns whether the server will read it.
    fn tell(&mut self, wanted: u8, ports: VsockPorts) -> bool {
        if self.hung_up {
            return false;
        }
        let mut request = [wanted; REQUEST_BYTES];
        request[1..].copy_from_slice(&ports.encode());
        match self.server.write(&request) {
            Ok(REQUEST_BYTES) => true,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
            // The server could not tell where the next request starts.
            _ => {
                self.hung_up = true;
                false
            }
        }
    }

    /// The next answer that has come. After the server hung up, every request that is open gets one.
    pub(super) fn answered(&mut self) -> Option<VsockAnswer> {
        let answer = self.next_answer();
        while let Some(&ports) = self.received.last() {
            if !self.tell(RECEIVED, ports) {
                break;
            }
            self.received.pop();
        }
        answer
    }

    fn next_answer(&mut self) -> Option<VsockAnswer> {
        while !self.hung_up {
            let mut bytes = [0; ANSWER_BYTES];
            let wanted = ANSWER_BYTES - self.answer.len();
            match receive_with_descriptors(&self.server, &mut bytes[..wanted]) {
                Ok((0, _)) => self.hung_up = true,
                Ok((received, descriptors)) => {
                    self.answer.extend_from_slice(&bytes[..received]);
                    self.service = descriptors.into_iter().next().or(self.service.take());
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return None,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => self.hung_up = true,
            }
            if self.answer.len() < ANSWER_BYTES {
                continue;
            }
            let ports = self.answer.first_chunk().map(|bytes| VsockPorts::decode(*bytes));
            self.answer.clear();
            let service = self.service.take();
            self.received.extend(ports.filter(|_| service.is_some()));
            // The guest may have asked twice before the first answer came.
            let Some((ports, (buf_alloc, fwd_cnt))) = ports.and_then(|ports| self.asked.remove_entry(&ports)) else {
                continue;
            };
            return Some(VsockAnswer { ports, stream: service.map(UnixStream::from), buf_alloc, fwd_cnt });
        }
        let (ports, (buf_alloc, fwd_cnt)) = self.asked.pop_first()?;
        Some(VsockAnswer { ports, stream: None, buf_alloc, fwd_cnt })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::net::UnixListener;

    fn wait_for(services: &mut VsockServices) -> VsockAnswer {
        loop {
            if let Some(answer) = services.answered() {
                return answer;
            }
            thread::yield_now();
        }
    }

    #[test]
    fn a_guest_reaches_the_services_of_its_vm_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("vm.sock");
        let service = UnixListener::bind(dir.path().join("vm.sock_7")).unwrap();
        let mut services = VsockServices::new(serve(&vsock).unwrap()).unwrap();
        assert!(services.answered().is_none());

        assert!(services.ask(VsockPorts { host: 8, guest: 1 }, 10, 11));
        assert!(services.ask(VsockPorts { host: 7, guest: 2 }, 20, 21));
        let refused = wait_for(&mut services);
        assert_eq!((refused.ports, refused.stream.is_some()), (VsockPorts { host: 8, guest: 1 }, false));
        let answer = wait_for(&mut services);
        assert_eq!(answer.ports, VsockPorts { host: 7, guest: 2 });
        assert_eq!((answer.buf_alloc, answer.fwd_cnt), (20, 21));
        let mut stream = answer.stream.unwrap();
        let (mut connected, _) = service.accept().unwrap();
        connected.write_all(b"hello").unwrap();
        let mut said = [0; 5];
        stream.read_exact(&mut said).unwrap();
        assert_eq!(&said, b"hello");
    }

    #[test]
    fn the_server_keeps_a_connection_until_it_has_come() {
        let dir = tempfile::tempdir().unwrap();
        let service = UnixListener::bind(dir.path().join("vm.sock_7")).unwrap();
        let mut server = UnixStream::from(serve(&dir.path().join("vm.sock")).unwrap());
        let mut tell = |wanted: u8, guest: u32| {
            let request = [&[wanted][..], &VsockPorts { host: 7, guest }.encode()].concat();
            server.write_all(&request).unwrap();
            if wanted == ASK {
                // Dropped at once, like a message that is lost on its way.
                assert_eq!(receive_with_descriptors(&server, &mut [0; ANSWER_BYTES]).unwrap().1.len(), 1);
            }
        };
        tell(ASK, 1);
        let (mut first, _) = service.accept().unwrap();
        // The server is through with the first request when it answers the second.
        tell(ASK, 2);
        first.set_nonblocking(true).unwrap();
        assert_eq!(first.read(&mut [0]).unwrap_err().kind(), io::ErrorKind::WouldBlock);

        tell(RECEIVED, 1);
        first.set_nonblocking(false).unwrap();
        assert_eq!(first.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn a_request_is_refused_once_the_server_has_gone() {
        let (server, asking) = UnixStream::pair().unwrap();
        let mut services = VsockServices::new(asking.into()).unwrap();
        let ports = VsockPorts { host: 7, guest: 2 };
        assert!(services.ask(ports, 1, 2));
        drop(server);
        let refused = wait_for(&mut services);
        assert_eq!((refused.ports, refused.stream.is_some()), (ports, false));
        assert!(services.answered().is_none());
        assert!(!services.ask(ports, 1, 2));
    }
}
