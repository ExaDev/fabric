//! A host that speaks to a daemon as its peers do, from a runtime of its own, so that nothing it does needs the one of the daemon. Every call blocks the thread of the caller.

use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fabric_node::daemon::{DaemonConfig, FabricDaemon};
use fabric_node::failover::ClusterVmLease;
use fabric_schema::identity::HostId;
use minicbor::{Decode, Encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use wire_mesh_kernel::adapters::node_identity::derive_device_id_from_public_key;
use wire_mesh_tokio::adapters::{AuthenticatedStream, TlsIdentity, TlsTransport};

const SIGN_DOMAIN: &[u8] = b"fabric/daemon-peer-rpc/v1";
/// What a connection for renewals begins with, ahead of the TLS handshake.
const RENEWALS: &[u8; 8] = b"FABRICP0";
const ERROR: u8 = 8;
const CLUSTER_LEASE_SYNC: u8 = 34;
const WITNESS_LEASE_VOTE: u8 = 49;
const LEASE_RENEWAL: u8 = 87;

/// Long enough for any answer of a daemon that works. No test waits for all of it.
const PATIENCE: Duration = Duration::from_secs(30);

/// Runs the connections of every host in this file.
static OUTSIDE: LazyLock<Runtime> = LazyLock::new(|| Runtime::new().unwrap());

/// Wait for `step` on this thread, but no longer than `patience`. The caller may be a task of another runtime, inside which none can be waited for, so a thread of its own does it.
fn wait<T: Send>(patience: Duration, step: impl Future<Output = io::Result<T>> + Send) -> io::Result<T> {
    let limited = async { tokio::time::timeout(patience, step).await.unwrap_or_else(|_| Err(ErrorKind::TimedOut.into())) };
    std::thread::scope(|scope| scope.spawn(|| OUTSIDE.block_on(limited)).join().unwrap())
}

#[derive(Encode, Decode)]
#[cbor(map)]
struct Frame {
    #[n(1)]
    request_id: u64,
    #[n(2)]
    sender: HostId,
    #[cbor(n(3), with = "minicbor::bytes")]
    public_key: [u8; 32],
    #[n(4)]
    op: u8,
    #[cbor(n(5), with = "minicbor::bytes")]
    payload: Vec<u8>,
    #[cbor(n(6), with = "minicbor::bytes")]
    signature: [u8; 64],
}

impl Frame {
    fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SIGN_DOMAIN);
        hasher.update(&self.request_id.to_be_bytes());
        hasher.update(&self.sender.0);
        hasher.update(&self.public_key);
        hasher.update(&[self.op]);
        hasher.update(&(self.payload.len() as u64).to_be_bytes());
        hasher.update(&self.payload);
        *hasher.finalize().as_bytes()
    }
}

/// The lease of a session that its primary asks for.
#[derive(Debug, Clone, Encode)]
#[cbor(map)]
pub struct Renewal {
    #[n(0)]
    pub vm_name: String,
    #[n(1)]
    pub mig_id: String,
    #[n(2)]
    pub shadow: HostId,
    #[n(3)]
    pub committed_epoch: u64,
    #[n(4)]
    pub fencing_token: u64,
    #[n(5)]
    pub sent_boot_ms: u64,
    #[n(6)]
    pub writable_layer2: bool,
}

#[derive(Encode)]
#[cbor(map)]
struct RenewalReq<'a> {
    #[n(0)]
    nonce: u64,
    #[n(1)]
    renewals: &'a [Renewal],
}

#[derive(Debug, Decode)]
#[cbor(map)]
pub struct RenewalVote {
    #[n(0)]
    pub granted: bool,
    #[n(1)]
    pub superseded: bool,
    #[n(2)]
    pub reason: String,
}

#[derive(Decode)]
#[cbor(map)]
struct RenewalResp {
    #[n(0)]
    nonce: u64,
    #[n(1)]
    votes: Vec<RenewalVote>,
}

#[derive(Encode)]
#[cbor(map)]
enum VoteReq {
    #[n(1)]
    Promote {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        candidate: HostId,
        #[n(2)]
        proposed_fence: u64,
        #[n(4)]
        mig_id: String,
    },
    #[n(2)]
    End {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        owner: HostId,
        #[n(2)]
        reason: String,
        #[n(3)]
        mig_id: String,
    },
}

#[derive(Debug, Decode)]
#[cbor(map)]
pub struct Vote {
    #[n(0)]
    pub granted: bool,
    #[n(1)]
    pub fencing_token: u64,
    #[n(2)]
    pub reason: String,
}

/// The leases of persistent VMs that a host knows of.
#[derive(Encode)]
#[cbor(map)]
struct LeaseNews<'a> {
    #[n(0)]
    leases: [&'a ClusterVmLease; 1],
    /// The addresses of services that moved, of which there are none.
    #[n(1)]
    moved: [u8; 0],
}

#[derive(Decode)]
#[cbor(map)]
struct KnownLeases {
    #[n(0)]
    leases: Vec<ClusterVmLease>,
}

/// A peer of the daemon, which has no daemon itself.
pub struct Host {
    key: SigningKey,
    /// Its boot clock, which each request moves on.
    clock: AtomicU64,
}

impl Host {
    pub fn new(seed: u8) -> Self {
        Self { key: SigningKey::from_bytes(&[seed; 32]), clock: AtomicU64::new(1) }
    }

    pub fn id(&self) -> HostId {
        HostId(self.key.verifying_key().to_bytes())
    }

    fn tick(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::Relaxed)
    }

    fn sign(&self, request_id: u64, op: u8, payload: Vec<u8>) -> Frame {
        let mut frame = Frame { request_id, sender: self.id(), public_key: self.id().0, op, payload, signature: [0; 64] };
        frame.signature = self.key.sign(&frame.digest()).to_bytes();
        frame
    }

    /// Connect to `voter`, which has to prove its key, with the one of this host. `greeting` goes ahead of that.
    async fn connect(&self, voter: &Voter, greeting: &[u8]) -> io::Result<AuthenticatedStream> {
        let tls = TlsTransport::new(TlsIdentity::from_ed25519_secret(self.key.as_bytes()).unwrap());
        let mut stream = TcpStream::connect(voter.address).await?;
        stream.write_all(greeting).await?;
        tls.connect_over(stream, derive_device_id_from_public_key(&voter.id.0)).await.map_err(io::Error::other)
    }

    /// Send `payload` on `stream`, and return the answer, which `voter` has to have signed.
    async fn exchange(&self, stream: &mut AuthenticatedStream, voter: HostId, op: u8, payload: Vec<u8>) -> io::Result<Frame> {
        let request_id = self.tick();
        let request = minicbor::to_vec(self.sign(request_id, op, payload)).unwrap();
        stream.write_u32(u32::try_from(request.len()).unwrap()).await?;
        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut answer = vec![0; stream.read_u32().await? as usize];
        stream.read_exact(&mut answer).await?;
        let answer: Frame = minicbor::decode(&answer).unwrap();
        assert_eq!((answer.request_id, answer.sender, HostId(answer.public_key)), (request_id, voter, voter));
        let key = VerifyingKey::from_bytes(&answer.public_key).unwrap();
        key.verify(&answer.digest(), &Signature::from_bytes(&answer.signature)).unwrap();
        Ok(answer)
    }

    /// Ask `voter` once to let this host take the session over, in the name of `candidate`. Fails if it does not answer within `patience`.
    pub fn ask_to_take_over(&self, voter: &Voter, session: &Renewal, candidate: HostId, patience: Duration) -> io::Result<Vote> {
        let request = VoteReq::Promote {
            vm_name: session.vm_name.clone(),
            candidate,
            proposed_fence: session.fencing_token + 1,
            mig_id: session.mig_id.clone(),
        };
        self.vote(voter, &request, patience)
    }

    pub fn take_over(&self, voter: &Voter, session: &Renewal) -> Vote {
        self.ask_to_take_over(voter, session, self.id(), PATIENCE).unwrap()
    }

    /// End the session in the name of `owner`.
    pub fn end(&self, voter: &Voter, session: &Renewal, owner: HostId) -> Vote {
        let request = VoteReq::End {
            vm_name: session.vm_name.clone(),
            owner,
            reason: "test".into(),
            mig_id: session.mig_id.clone(),
        };
        self.vote(voter, &request, PATIENCE).unwrap()
    }

    /// Tell `voter` of `lease`, and return the lease of that VM that it goes by from then on.
    pub fn tell_lease(&self, voter: &Voter, lease: &ClusterVmLease) -> ClusterVmLease {
        let known = self.try_tell_lease(voter, lease).expect("the daemon takes the news");
        known.into_iter().find(|known| known.vm_name == lease.vm_name).expect("the daemon knows of the lease")
    }

    /// Every lease that `voter` knows of after the news of `lease`, or `None` if it does not take it.
    pub fn try_tell_lease(&self, voter: &Voter, lease: &ClusterVmLease) -> Option<Vec<ClusterVmLease>> {
        let news = minicbor::to_vec(LeaseNews { leases: [lease], moved: [] }).unwrap();
        let answer = self.ask(voter, CLUSTER_LEASE_SYNC, news, PATIENCE).ok()?;
        (answer.op == CLUSTER_LEASE_SYNC).then(|| minicbor::decode::<KnownLeases>(&answer.payload).unwrap().leases)
    }

    /// Send `payload` on a connection of its own, and return the answer.
    fn ask(&self, voter: &Voter, op: u8, payload: Vec<u8>, patience: Duration) -> io::Result<Frame> {
        wait(patience, async {
            let mut stream = self.connect(voter, &[]).await?;
            self.exchange(&mut stream, voter.id, op, payload).await
        })
    }

    fn vote(&self, voter: &Voter, request: &VoteReq, patience: Duration) -> io::Result<Vote> {
        let answer = self.ask(voter, WITNESS_LEASE_VOTE, minicbor::to_vec(request).unwrap(), patience)?;
        assert_ne!(answer.op, ERROR, "{}", String::from_utf8_lossy(&answer.payload));
        Ok(minicbor::decode(&answer.payload).unwrap())
    }

    /// A connection on which this host renews its leases with `voter`.
    pub fn renewals<'a>(&'a self, voter: &Voter) -> Renewals<'a> {
        let stream = wait(PATIENCE, self.connect(voter, RENEWALS)).unwrap();
        Renewals { host: self, voter: voter.id, stream }
    }
}

pub struct Renewals<'a> {
    host: &'a Host,
    voter: HostId,
    stream: AuthenticatedStream,
}

impl Renewals<'_> {
    /// Renew the lease of `session`. Fails if the voter ends the connection instead of an answer.
    pub fn renew(&mut self, session: &Renewal) -> io::Result<RenewalVote> {
        let nonce = self.host.tick();
        let renewals = &[Renewal { sent_boot_ms: self.host.tick(), ..session.clone() }];
        let request = minicbor::to_vec(RenewalReq { nonce, renewals }).unwrap();
        let answer = wait(PATIENCE, self.host.exchange(&mut self.stream, self.voter, LEASE_RENEWAL, request))?;
        assert_eq!(answer.op, LEASE_RENEWAL);
        let answer: RenewalResp = minicbor::decode(&answer.payload).unwrap();
        assert_eq!(answer.nonce, nonce, "an old answer extends no lease");
        let [vote] = <[RenewalVote; 1]>::try_from(answer.votes).unwrap();
        Ok(vote)
    }
}

/// The daemon that votes, as its peers know it.
#[derive(Clone, Copy)]
pub struct Voter {
    pub id: HostId,
    pub address: SocketAddr,
}

impl Voter {
    pub fn of(daemon: &FabricDaemon) -> Self {
        Self { id: daemon.identity().host_id, address: daemon.listen_addr() }
    }
}

/// Start a daemon with its state in `dir`, which knows each of `hosts`.
pub async fn start(dir: &Path, hosts: &[&Host]) -> FabricDaemon {
    let daemon = FabricDaemon::start(DaemonConfig {
        state_dir: dir.join("state"),
        node_name: "voter".into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        socket_path: dir.join("voter.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    for host in hosts {
        daemon.enroll_peer(host.id()).await.unwrap();
    }
    daemon
}
