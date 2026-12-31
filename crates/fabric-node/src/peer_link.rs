//! The connections between daemons.
//!
//! Each is TLS 1.3 in which both ends prove the key that is their host id, so nobody on the way reads what the hosts say, or says something in the name of one. The frames in it are signed as well, by a host that a daemon still has to check: TLS says who is at the other end, and not whether that host is enrolled.

use std::io;

use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, QosClass};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, lookup_host};
use wire_mesh_kernel::adapters::node_identity::derive_device_id_from_public_key;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_tokio::adapters::{AuthenticatedAcceptor, AuthenticatedStream, TlsIdentity, TlsTransport};

use crate::hw_identity::HostIdentityAnchor;
use crate::qos;

/// A connection to a peer, whose host id [`is_from`] checks.
pub(crate) type PeerStream = AuthenticatedStream;

/// Makes and takes the connections of one host.
pub(crate) struct PeerLinks {
    tls: TlsTransport,
    acceptor: AuthenticatedAcceptor,
}

impl PeerLinks {
    /// # Errors
    ///
    /// `InvalidState` when there is no certificate for the key of `identity`.
    pub(crate) fn new(identity: &HostIdentityAnchor) -> FabricResult<Self> {
        let failed = |e| FabricError::InvalidState(format!("the certificate of this host: {e}"));
        let certificate = TlsIdentity::from_ed25519_secret(identity.signing_key().as_bytes()).map_err(failed)?;
        let tls = TlsTransport::new(certificate);
        let acceptor = tls.authenticated_acceptor().map_err(failed)?;
        Ok(Self { tls, acceptor })
    }

    /// Connect to `peer` at `addr`, with the marks of `class`. `greeting` goes ahead of the handshake, where anyone can read and change it.
    ///
    /// # Errors
    ///
    /// `Transport` when nobody answers there or another host does, which is sent nothing but `greeting`.
    pub(crate) async fn dial(
        &self,
        addr: &str,
        peer: HostId,
        class: Option<QosClass>,
        greeting: &[u8],
    ) -> FabricResult<PeerStream> {
        let failed = |e: io::Error| FabricError::Transport(format!("connect peer {addr}: {e}"));
        let mut stream = TcpStream::connect(addr).await.map_err(failed)?;
        stream.set_nodelay(true).map_err(failed)?;
        if let Some(class) = class {
            qos::mark(&stream, class).map_err(failed)?;
        }
        stream.write_all(greeting).await.map_err(failed)?;
        let secured = self.tls.connect_over(stream, device_of(peer)).await;
        secured.map_err(|e| FabricError::Transport(format!("connect peer {addr}: {e}")))
    }

    /// Connect to whichever host answers at `addr`. The caller has to find out whether it is one that it may talk to.
    ///
    /// # Errors
    ///
    /// `Transport` when nobody answers there.
    pub(crate) async fn dial_anyone(&self, addr: &str) -> FabricResult<PeerStream> {
        let resolved = lookup_host(addr).await.map_err(|e| FabricError::Transport(format!("look {addr} up: {e}")))?;
        let mut failed = FabricError::Transport(format!("connect peer {addr}: no address"));
        for address in resolved {
            match self.tls.connect_unpinned(address).await {
                Ok(stream) => return Ok(stream),
                Err(e) => failed = FabricError::Transport(format!("connect peer {addr}: {e}")),
            }
        }
        Err(failed)
    }

    /// Take the connection that came in on `stream`.
    ///
    /// # Errors
    ///
    /// `Transport` when the other end proves no key, or takes longer than a handshake may.
    pub(crate) async fn accept(&self, stream: TcpStream) -> FabricResult<PeerStream> {
        self.acceptor.accept(stream).await.map_err(|e| FabricError::Transport(format!("a connection of a peer: {e}")))
    }
}

/// The name that TLS gives to the key of `host`.
fn device_of(host: HostId) -> DeviceId {
    derive_device_id_from_public_key(&host.0)
}

/// Whether `host` is at the other end of `stream`.
pub(crate) fn is_from(stream: &PeerStream, host: HostId) -> bool {
    stream.peer_device_id() == device_of(host)
}

/// Refuse what came over `stream` in the name of `sender`, unless that host is at the other end.
pub(crate) fn check_sender(stream: &PeerStream, sender: HostId) -> FabricResult<()> {
    if is_from(stream, sender) {
        Ok(())
    } else {
        Err(FabricError::Denied("the frame is from another host than the connection".into()))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::{Arc, Mutex};

    use fabric_schema::lease::Digest32;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;
    use crate::daemon::tests::enrolled_pair;
    use crate::daemon::{FabricDaemon, PeerFrameEnvelope, PeerFrameOp, read_framed_bytes, sign_peer_frame, write_framed_bytes};
    use crate::hw_identity::load_or_create_host_identity;
    use crate::node_bound::tests::short_dir;

    /// Pass everything on between whoever connects and `to`, and keep it. Returns the address to connect to.
    async fn tapped(to: String) -> (String, Arc<Mutex<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let tap = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((near, _)) = listener.accept().await {
                let far = TcpStream::connect(&to).await.unwrap();
                let ((near_read, near_write), (far_read, far_write)) = (near.into_split(), far.into_split());
                for (mut from, mut into) in [(near_read, far_write), (far_read, near_write)] {
                    let tap = Arc::clone(&tap);
                    tokio::spawn(async move {
                        let mut buffer = vec![0; 16 * 1024];
                        while let Ok(count @ 1..) = from.read(&mut buffer).await {
                            tap.lock().unwrap().extend_from_slice(&buffer[..count]);
                            if into.write_all(&buffer[..count]).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            }
        });
        (address, seen)
    }

    fn has(bytes: &[u8], part: &[u8]) -> bool {
        bytes.windows(part.len()).any(|window| window == part)
    }

    #[tokio::test]
    async fn nobody_on_the_way_reads_what_two_hosts_say() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (address, seen) = tapped(b.listen_addr().to_string()).await;
        // Known to neither host by the address of the tap, so this is how a host joins.
        a.join_peer(&address).await.unwrap();
        let chunk = b"what only the two hosts know ".repeat(100);
        b.cas.put_chunk(&chunk).await.unwrap();
        let ask = minicbor::to_vec(Digest32(*blake3::hash(&chunk).as_bytes())).unwrap();
        let answer = a.call_peer_addr_raw(&address, PeerFrameOp::CasGetChunk, None, ask, Some(b.identity().host_id)).await;
        assert_eq!(answer.unwrap().payload, chunk);

        let seen = seen.lock().unwrap();
        assert!(seen.len() > chunk.len(), "only {} bytes went through the tap", seen.len());
        assert!(!has(&seen, &chunk[..29]), "the chunk can be read on the way");
        for host in [a, b] {
            assert!(!has(&seen, &host.identity().host_id.0), "the frames of {} can be read on the way", host.identity().node_name);
        }
    }

    /// The answer of `daemon` to a frame with `op` that `signer` signed, over a connection of `sender`.
    async fn asked_as(daemon: &FabricDaemon, sender: &PeerLinks, signer: &HostIdentityAnchor, op: PeerFrameOp) -> PeerFrameEnvelope {
        let address = daemon.listen_addr().to_string();
        let mut stream = sender.dial(&address, daemon.identity().host_id, None, &[]).await.unwrap();
        let frame = sign_peer_frame(signer, 1, op, Vec::new());
        write_framed_bytes(&mut stream, &minicbor::to_vec(&frame).unwrap()).await.unwrap();
        minicbor::decode(&read_framed_bytes(&mut stream).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn a_frame_counts_only_on_a_connection_of_the_host_that_signed_it() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let stranger = load_or_create_host_identity(&tmp.path().join("stranger"), "stranger").unwrap();
        let own = PeerLinks::new(a.identity()).unwrap();
        let others = PeerLinks::new(&stranger).unwrap();
        assert_eq!(asked_as(b, &own, a.identity(), PeerFrameOp::VmListRemote).await.op, PeerFrameOp::VmListRemote);
        // As someone would who kept a frame of a host and sends it again.
        let refused = asked_as(b, &others, a.identity(), PeerFrameOp::VmListRemote).await;
        assert_eq!(refused.op, PeerFrameOp::Error);
        let why = String::from_utf8(refused.payload).unwrap();
        assert!(why.contains("another host than the connection"), "{why}");
    }

    #[tokio::test]
    async fn a_peer_without_tls_is_not_answered() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let mut stream = TcpStream::connect(b.listen_addr()).await.unwrap();
        let frame = minicbor::to_vec(sign_peer_frame(a.identity(), 1, PeerFrameOp::VmListRemote, Vec::new())).unwrap();
        write_framed_bytes(&mut stream, &frame).await.unwrap();
        let mut answer = Vec::new();
        // The end of the connection may arrive as a reset.
        let _ = stream.read_to_end(&mut answer).await;
        assert!(!has(&answer, &b.identity().host_id.0), "the daemon answered over plain TCP");
    }

    #[tokio::test]
    async fn another_host_at_the_address_of_a_peer_is_sent_nothing() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let stranger = load_or_create_host_identity(&tmp.path().join("stranger"), "stranger").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let links = PeerLinks::new(&stranger).unwrap();
        for expected in [Some(b.identity().host_id), None] {
            let (sent, heard) = tokio::join!(
                a.call_peer_addr_raw(&address, PeerFrameOp::PeerHello, None, b"secret".to_vec(), expected),
                async {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut stream = links.accept(stream).await.ok()?;
                    read_framed_bytes(&mut stream).await.ok()
                }
            );
            sent.unwrap_err();
            assert_eq!(heard, None, "with {expected:?} expected");
        }
    }
}
