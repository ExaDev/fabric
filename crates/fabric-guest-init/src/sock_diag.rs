//! The connections that this guest has with something outside it, from the socket diagnostics of the kernel (`NETLINK_SOCK_DIAG`).

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;

use fabric_schema::guest_rpc::GUEST_AGENT_VSOCK_PORT;
use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType, ipproto, netlink};

use crate::network::{Message, family, number};

/// `SOCK_DIAG_BY_FAMILY` of `linux/sock_diag.h`, the kind of every request and of every socket in an answer.
const SOCK_DIAG_BY_FAMILY: u16 = 20;
/// `NLM_F_DUMP` of `linux/netlink.h`: name every socket that fits the request.
const NLM_F_DUMP: u16 = 0x300;
/// `NLMSG_DONE` of `linux/netlink.h`, the end of an answer.
const NLMSG_DONE: u16 = 3;
/// `AF_VSOCK` of `linux/socket.h`.
const AF_VSOCK: u8 = 40;
/// The kernel answers a dump in datagrams of at most this many bytes.
const LONGEST_ANSWER: usize = 32 * 1024;

/// States of `net/tcp_states.h`, which UDP and vsock sockets have as well.
mod state {
    pub const ESTABLISHED: u32 = 1;
    pub const SYN_SENT: u32 = 2;
    pub const TIME_WAIT: u32 = 6;
    pub const CLOSE: u32 = 7;
    pub const LISTEN: u32 = 10;
    /// The last one, `TCP_NEW_SYN_RECV`.
    pub const LAST: u32 = 12;
}

/// A connection of this guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Connection {
    Tcp { local: SocketAddr, remote: SocketAddr },
    Udp { local: SocketAddr, remote: SocketAddr },
    /// The ports of a connection that this guest has with its host.
    Vsock { local: u32, remote: u32 },
}

impl fmt::Display for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp { local, remote } => write!(f, "tcp {local} to {remote}"),
            Self::Udp { local, remote } => write!(f, "udp {local} to {remote}"),
            Self::Vsock { local, remote } => write!(f, "vsock port {local} to port {remote}"),
        }
    }
}

/// The TCP connections, whole or in part, and the connected UDP sockets of this network namespace that lead out of it. A socket that listens is none, and neither is one that only waits for late packets.
///
/// # Errors
///
/// The kernel did not say, for one because it was built without these diagnostics.
pub fn internet_connections() -> io::Result<Vec<Connection>> {
    let every_state = (1 << (state::LAST + 1)) - 2;
    let tcp_states = every_state & !(1 << state::LISTEN | 1 << state::CLOSE | 1 << state::TIME_WAIT);
    let mut connections = Vec::new();
    for any in [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED)] {
        for (protocol, states) in [(ipproto::TCP, tcp_states), (ipproto::UDP, 1 << state::ESTABLISHED)] {
            let number = u8::try_from(protocol.as_raw().get()).map_err(io::Error::other)?;
            for (local, remote) in inet_sockets(family(any), number, states)? {
                if leads_out(local.ip(), remote.ip()) {
                    let is_tcp = protocol == ipproto::TCP;
                    connections.push(if is_tcp { Connection::Tcp { local, remote } } else { Connection::Udp { local, remote } });
                }
            }
        }
    }
    Ok(connections)
}

/// The vsock connections of this guest, apart from those that its host has with the agent. The agent knows itself what these are for.
///
/// # Errors
///
/// The kernel did not say, for one because it was built without these diagnostics.
pub fn vsock_connections() -> io::Result<Vec<Connection>> {
    let states: u32 = 1 << state::ESTABLISHED | 1 << state::SYN_SENT;
    // `struct vsock_diag_req`.
    let mut request = vec![AF_VSOCK, 0, 0, 0];
    request.extend(states.to_ne_bytes());
    request.extend([0; 16]);
    let sockets = dump(&request, "vsock")?;
    let connection = |socket: &Vec<u8>| {
        // `struct vsock_diag_msg`.
        let word = |at: usize| socket.get(at..)?.first_chunk().map(|bytes| u32::from_ne_bytes(*bytes));
        Some(Connection::Vsock { local: word(8)?, remote: word(16)? })
    };
    let connections: Vec<Connection> =
        sockets.iter().map(|socket| connection(socket).ok_or_else(unknown_answer)).collect::<io::Result<_>>()?;
    let is_with_agent = |connection: &Connection| {
        matches!(connection, Connection::Vsock { local, .. } if *local == GUEST_AGENT_VSOCK_PORT)
    };
    Ok(connections.into_iter().filter(|connection| !is_with_agent(connection)).collect())
}

fn leads_out(local: IpAddr, remote: IpAddr) -> bool {
    let (local, remote) = (local.to_canonical(), remote.to_canonical());
    !remote.is_loopback() && remote != local
}

/// Both ends of every socket of `protocol` that is in one of `states`, a set of bits.
fn inet_sockets(family: u8, protocol: u8, states: u32) -> io::Result<Vec<(SocketAddr, SocketAddr)>> {
    // `struct inet_diag_req_v2`, with an empty `struct inet_diag_sockid`.
    let mut request = vec![family, protocol, 0, 0];
    request.extend(states.to_ne_bytes());
    request.extend([0; 48]);
    let sockets = dump(&request, format_args!("protocol {protocol} of family {family}"))?;
    sockets.iter().map(|socket| ends(socket).ok_or_else(unknown_answer)).collect()
}

/// Both ends of the socket that a `struct inet_diag_msg` describes.
fn ends(socket: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let port = |at: usize| socket.get(at..)?.first_chunk().map(|bytes| u16::from_be_bytes(*bytes));
    let is_v4 = *socket.first()? == family(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let address = |at: usize| -> Option<IpAddr> {
        let bytes = socket.get(at..)?;
        Some(if is_v4 {
            Ipv4Addr::from(*bytes.first_chunk()?).into()
        } else {
            Ipv6Addr::from(*bytes.first_chunk::<16>()?).into()
        })
    };
    Some((SocketAddr::new(address(8)?, port(4)?), SocketAddr::new(address(24)?, port(6)?)))
}

/// What the kernel has on every socket that `request` asks for.
fn dump(request: &[u8], what: impl fmt::Display) -> io::Result<Vec<Vec<u8>>> {
    let failed = |e: io::Error| io::Error::new(e.kind(), format!("list the sockets of {what}: {e}"));
    let flags = SocketFlags::CLOEXEC;
    let socket = rustix::net::socket_with(AddressFamily::NETLINK, SocketType::RAW, flags, Some(netlink::SOCK_DIAG));
    let socket: OwnedFd = socket.map_err(|e| failed(e.into()))?;
    Message::new(SOCK_DIAG_BY_FAMILY, NLM_F_DUMP, request).ask(&socket).map_err(failed)?;

    let mut sockets = Vec::new();
    let mut datagram = vec![0; LONGEST_ANSWER];
    loop {
        let (received, _) =
            rustix::net::recv(&socket, &mut datagram[..], RecvFlags::empty()).map_err(|e| failed(e.into()))?;
        let answer = datagram.get(..received).ok_or_else(unknown_answer)?;
        if collect(answer, &mut sockets).map_err(failed)? {
            return Ok(sockets);
        }
    }
}

/// Add the bodies of the messages in `datagram` to `sockets`. Returns whether it has the end of the answer.
fn collect(mut datagram: &[u8], sockets: &mut Vec<Vec<u8>>) -> io::Result<bool> {
    while !datagram.is_empty() {
        let (length, kind) = header(datagram).ok_or_else(unknown_answer)?;
        let body = datagram.get(Message::HEADER..length).ok_or_else(unknown_answer)?;
        match kind {
            SOCK_DIAG_BY_FAMILY => sockets.push(body.to_vec()),
            // Both begin with an error. Only the end can have none, which is 0.
            NLMSG_DONE | number::NLMSG_ERROR => {
                return match i32::from_ne_bytes(*body.first_chunk().ok_or_else(unknown_answer)?) {
                    0 if kind == NLMSG_DONE => Ok(true),
                    0 => Err(unknown_answer()),
                    code => Err(io::Error::from_raw_os_error(-code)),
                };
            }
            _ => return Err(unknown_answer()),
        }
        datagram = datagram.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(false)
}

/// Length and kind of the first message in `datagram`.
fn header(datagram: &[u8]) -> Option<(usize, u16)> {
    let length = u32::from_ne_bytes(*datagram.first_chunk()?);
    let kind = u16::from_ne_bytes(*datagram.get(4..)?.first_chunk()?);
    Some((usize::try_from(length).ok()?, kind))
}

fn unknown_answer() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "an unknown answer of the kernel")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(Message::HEADER + body.len()).unwrap();
        let mut bytes = length.to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend([0; 10]);
        bytes.extend(body);
        bytes
    }

    #[test]
    fn an_answer_goes_on_until_its_end() {
        let mut sockets = Vec::new();
        let datagram = [message(SOCK_DIAG_BY_FAMILY, &[1; 4]), message(SOCK_DIAG_BY_FAMILY, &[2; 8])].concat();
        assert!(!collect(&datagram, &mut sockets).unwrap());
        assert!(collect(&message(NLMSG_DONE, &[0; 4]), &mut sockets).unwrap());
        assert_eq!(sockets, [vec![1; 4], vec![2; 8]]);
    }

    /// Without a socket in the answer, an error must not look like a guest that has no connections.
    #[test]
    fn an_error_is_not_an_empty_answer() {
        let missing = (-rustix::io::Errno::NOENT.raw_os_error()).to_ne_bytes();
        for kind in [number::NLMSG_ERROR, NLMSG_DONE] {
            let error = collect(&message(kind, &missing), &mut Vec::new()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
        let cut = &message(SOCK_DIAG_BY_FAMILY, &[1; 8])[..20];
        for broken in [cut, &cut[..3], &message(9, &[0; 4]), &message(number::NLMSG_ERROR, &[0; 4])] {
            assert_eq!(collect(broken, &mut Vec::new()).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn a_connection_within_the_guest_does_not_lead_out() {
        let leads = |local: &str, remote: &str| leads_out(local.parse().unwrap(), remote.parse().unwrap());
        for (local, remote) in [
            ("127.0.0.1", "127.0.0.1"),
            ("::ffff:127.0.0.1", "::ffff:127.0.0.53"),
            ("::1", "::1"),
            ("192.0.2.1", "192.0.2.1"),
        ] {
            assert!(!leads(local, remote), "{local} to {remote}");
        }
        for (local, remote) in [("192.0.2.1", "192.0.2.2"), ("::ffff:192.0.2.1", "::ffff:192.0.2.2"), ("2001:db8::1", "2001:db8::2")] {
            assert!(leads(local, remote), "{local} to {remote}");
        }
    }
}
