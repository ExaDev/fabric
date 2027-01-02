//! Streams that this host passes on to a program in a microVM, on whichever host the microVM runs.

use std::future::Future;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, sleep};

use crate::daemon::FabricDaemon;
use crate::daemon_m16::TcpStreamOrUnix;
use crate::l2_tcp_bridge::Ended;
use crate::resumable::{new_resume_key, relay};

/// How often a microVM is tried for a client that has no other, and the pause in between.
const ATTEMPTS: u32 = 8;
const PAUSE: Duration = Duration::from_millis(400);

/// How long the pause is before a lost stream is looked for again.
const RESUME_PAUSE: Duration = Duration::from_millis(150);

/// What is done about the loss of the connection below a stream.
pub(crate) struct OnLoss {
    /// How long to look for the microVM, which may have moved to another host.
    pub(crate) resume_for: Duration,
    /// Whether to ask a host that falls silent if it is still there. The stream of a client that has no other microVM to go to may as well wait for a host that sleeps.
    pub(crate) asks: bool,
    /// Told when the connection is lost, and when there is another.
    pub(crate) interrupted: watch::Sender<bool>,
}

impl OnLoss {
    /// For a client that needs this very microVM, such as one with a session in it.
    pub(crate) fn wait_long() -> Self {
        Self { resume_for: Duration::from_secs(45), asks: false, interrupted: watch::Sender::new(false) }
    }
}

/// The connection of a new stream, which nothing was passed over yet.
pub(crate) enum Opened {
    /// To the agent of the guest, which knows the stream by its name and can resume it.
    Resumable { connection: TcpStreamOrUnix, host: Option<HostId>, stream_id: [u8; 16], resume_key: [u8; 32] },
    /// To the program itself, in a guest whose agent resumes nothing.
    Plain(TcpStreamOrUnix),
    /// To the network of a guest without an agent.
    Network(TcpStreamOrUnix),
}

impl FabricDaemon {
    /// Open a stream to `port` of a microVM, without trying again. `stream_id` names it to the guest.
    pub(crate) async fn open_guest_stream(&self, vm: &str, port: u16, stream_id: [u8; 16]) -> FabricResult<Opened> {
        if self.can_bridge_core_vmm_net(vm).await {
            let network = self.open_core_vmm_net_once(vm).await;
            return network
                .map(Opened::Network)
                .ok_or_else(|| FabricError::Transport(format!("no host gives the network of '{vm}'")));
        }
        let resume_key = new_resume_key();
        let refused = match self.open_resumable_backend_once(vm, port, stream_id, resume_key, false, 0).await {
            Ok((connection, host)) => return Ok(Opened::Resumable { connection, host, stream_id, resume_key }),
            Err(e) => e,
        };
        let why = refused.to_string().to_ascii_lowercase();
        if !["unsupported", "decode", "no af_vsock", "unknown"].iter().any(|sign| why.contains(sign)) {
            return Err(refused);
        }
        // The agent is older than resumable streams, or there is none.
        self.open_proxy_backend(vm, port, stream_id).await.map(Opened::Plain)
    }

    /// Pass everything between `client` and the stream that was `opened` to `port` of `vm`, until either ends it. `accepted` is told when a guest without an agent takes the connection. One with an agent took it already.
    pub(crate) async fn carry<S>(
        &self,
        client: &mut S,
        vm: &str,
        port: u16,
        opened: Opened,
        on_loss: OnLoss,
        accepted: Option<oneshot::Sender<()>>,
    ) -> Ended
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        match opened {
            Opened::Network(network) => {
                self.bridge_core_vmm_l2_tcp(client, vm, port, network, &on_loss.interrupted, accepted).await
            }
            Opened::Plain(TcpStreamOrUnix::Tcp(mut program)) => plain(copy_bidirectional(client, &mut program)).await,
            Opened::Plain(TcpStreamOrUnix::Peer(mut program)) => plain(copy_bidirectional(client, &mut program)).await,
            Opened::Plain(TcpStreamOrUnix::Unix(mut program)) => plain(copy_bidirectional(client, &mut program)).await,
            Opened::Resumable { connection, host, stream_id, resume_key } => {
                let serving = Mutex::new(host);
                let on = || serving.lock().unwrap_or_else(PoisonError::into_inner);
                let reconnect = |received| {
                    let on_loss = &on_loss;
                    async move {
                        on_loss.interrupted.send_replace(true);
                        let deadline = Instant::now() + on_loss.resume_for;
                        let mut last_error = None;
                        while Instant::now() < deadline {
                            match self.open_resumable_backend_once(vm, port, stream_id, resume_key, true, received).await {
                                Ok((connection, host)) => {
                                    *on() = host;
                                    on_loss.interrupted.send_replace(false);
                                    return Some(connection);
                                }
                                Err(e) => last_error = Some(e.to_string()),
                            }
                            sleep(RESUME_PAUSE).await;
                        }
                        eprintln!("fabricd: stream to {vm}:{port} was lost and not resumed: {last_error:?}");
                        None
                    }
                };
                let answers = || {
                    let (host, asks) = (*on(), on_loss.asks);
                    async move {
                        match host {
                            Some(host) if asks => self.answers(host).await,
                            _ => true,
                        }
                    }
                };
                relay(client, connection, reconnect, answers).await
            }
        }
    }

    /// Whether the peer `host` answers at any of its addresses.
    async fn answers(&self, host: HostId) -> bool {
        // The guard does not outlast this statement.
        let peer = self.peers.lock().await.get(&host).cloned();
        match peer {
            Some(peer) => self.paths.answers(&peer).await,
            None => false,
        }
    }

    /// Bridge a client TCP/Unix stream through `TcpDialResumable` + `STREAM_RESUME` so open
    /// SSH sessions survive live migration and witness-fenced crash failover with zero drop.
    pub(crate) async fn bridge_resumable_client<S>(&self, mut client: S, vm: &str, port: u16, stream_id: [u8; 16])
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut attempts = 0;
        // What entered the session is held until the connection ends.
        let (_entered, opened) = loop {
            // The session may go dormant on another host in between, which this one learns by the gossip.
            let entered = match self.enter_session(vm, port).await {
                Ok(entered) => entered,
                Err(e) => {
                    eprintln!("fabricd: connection to {vm}:{port}: {e}");
                    return;
                }
            };
            match self.open_guest_stream(vm, port, stream_id).await {
                Ok(opened) => break (entered, opened),
                Err(e) => {
                    attempts += 1;
                    if attempts == ATTEMPTS {
                        // The host of the session may be gone, and another one about to start it.
                        let again = self.await_respawn(vm).await;
                        if !matches!(again, Ok(true)) {
                            eprintln!("fabricd: connection to {vm}:{port}: {}", again.err().unwrap_or(e));
                            return;
                        }
                        attempts = 0;
                    }
                }
            }
            sleep(PAUSE).await;
        };
        self.carry(&mut client, vm, port, opened, OnLoss::wait_long(), None).await;
    }
}

/// How a stream ended that ends with its connection.
async fn plain(copied: impl Future<Output = std::io::Result<(u64, u64)>>) -> Ended {
    if copied.await.is_ok() { Ended::Whole } else { Ended::Lost }
}
