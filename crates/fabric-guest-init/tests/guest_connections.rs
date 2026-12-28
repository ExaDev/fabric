#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]
//! What a guest gives up before it is captured: its swap, and the connections that lead out of it. The connections are in a network namespace, which takes root; run this with `sudo` as the test runner. A `dummy` device stands in for the virtio-net one: it takes every packet, and nothing answers.

use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::time::Duration;

use fabric_guest_init::sock_diag::{Connection, internet_connections};
use fabric_guest_init::swap::{resume, suspend, swap_to};
use rustix::net::{AddressFamily, SocketType};

/// Set for the run of the test inside namespaces of its own.
const IN_NAMESPACE: &str = "FABRIC_TEST_IN_NAMESPACE";

const DEVICE: &str = "ip link set lo up
    ip link add eth0 type dummy
    ip link set eth0 up
    ip address add 192.0.2.1/24 dev eth0
    ip address add 192.0.2.2/24 dev eth0
    ip address add 2001:db8::1/64 dev eth0 nodad
    ip address add 2001:db8::2/64 dev eth0 nodad";

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A connection from `own` to `remote`.
fn connected(own: &str, remote: SocketAddr) -> TcpStream {
    let socket = rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None).unwrap();
    rustix::net::bind(&socket, &address(own)).unwrap();
    rustix::net::connect(&socket, &remote).unwrap();
    socket.into()
}

#[test]
#[ignore = "takes root"]
fn only_a_connection_that_leads_out_of_the_guest_is_listed() {
    if std::env::var_os(IN_NAMESPACE).is_none() {
        let again = Command::new("unshare")
            .arg("--net")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "--ignored", "--nocapture", "only_a_connection_that_leads_out_of_the_guest_is_listed"])
            .env(IN_NAMESPACE, "1")
            .status()
            .unwrap();
        assert!(again.success());
        return;
    }
    assert!(Command::new("sh").args(["-ec", DEVICE]).status().unwrap().success());

    // Programs that listen, that talk within the guest, and that send to nobody in particular.
    let mut kept = Vec::new();
    for own in ["127.0.0.1:0", "[::1]:0", "192.0.2.1:0", "[2001:db8::1]:0"] {
        let listener = TcpListener::bind(own).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let served = listener.accept().unwrap().0;
        kept.push((listener, client, served));
    }
    let any = UdpSocket::bind("0.0.0.0:0").unwrap();
    let within = UdpSocket::bind("127.0.0.1:0").unwrap();
    within.connect(("127.0.0.1", any.local_addr().unwrap().port())).unwrap();
    assert_eq!(internet_connections().unwrap(), []);

    // A connected UDP socket, for each version of the protocol.
    for (own, remote) in [("192.0.2.1:0", "192.0.2.9:53"), ("[2001:db8::1]:0", "[2001:db8::9]:53")] {
        let socket = UdpSocket::bind(own).unwrap();
        socket.connect(remote).unwrap();
        let (local, remote) = (socket.local_addr().unwrap(), address(remote));
        assert_eq!(internet_connections().unwrap(), [Connection::Udp { local, remote }]);
    }

    // A connection that is still being made.
    for remote in ["192.0.2.9:80", "[2001:db8::9]:80"] {
        let remote = address(remote);
        let client = std::thread::spawn(move || TcpStream::connect_timeout(&remote, Duration::from_secs(2)));
        let listed = loop {
            let listed = internet_connections().unwrap();
            if !listed.is_empty() || client.is_finished() {
                break listed;
            }
        };
        assert!(matches!(listed[..], [Connection::Tcp { remote: to, .. }] if to == remote), "{listed:?}");
        assert!(client.join().unwrap().is_err());
        assert_eq!(internet_connections().unwrap(), []);
    }

    // Connections that are made, more of them than the kernel fits in one datagram. A guest has both ends of these only because this test has no other one.
    let listener = TcpListener::bind("192.0.2.2:0").unwrap();
    let ends: Vec<_> = (0..300)
        .map(|_| {
            let client = connected("192.0.2.1:0", listener.local_addr().unwrap());
            (client, listener.accept().unwrap().0)
        })
        .collect();
    let listed = internet_connections().unwrap();
    assert_eq!(listed.len(), 2 * ends.len());
    for (client, served) in &ends {
        for end in [client, served] {
            let (local, remote) = (end.local_addr().unwrap(), end.peer_addr().unwrap());
            assert!(listed.contains(&Connection::Tcp { local, remote }), "{local} to {remote}");
        }
    }
}

/// How many KiB are swapped to `path`, if the kernel swaps to it.
fn swapped_to(path: &str) -> Option<u64> {
    let swaps = std::fs::read_to_string("/proc/swaps").unwrap();
    let line = swaps.lines().find(|line| line.split_whitespace().next() == Some(path))?;
    line.split_whitespace().nth(3).unwrap().parse().ok()
}

#[test]
#[ignore = "takes root"]
fn a_guest_does_without_its_swap_for_as_long_as_it_is_suspended() {
    const SIZE: usize = 16 << 20;
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let path = dir.path().canonicalize().unwrap().join("swap");
    // The kernel takes no file with holes.
    std::fs::write(&path, vec![1; SIZE]).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let path = path.to_str().unwrap();

    swap_to(path, SIZE as u64).unwrap();
    assert!(swapped_to(path).is_some());
    suspend().unwrap();
    assert_eq!(swapped_to(path), None);
    // There is nothing left to suspend.
    suspend().unwrap();
    resume().unwrap();
    assert!(swapped_to(path).is_some());
    suspend().unwrap();
}
