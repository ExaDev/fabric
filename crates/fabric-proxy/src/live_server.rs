#![forbid(unsafe_code)]
//! Live TCP sleep-proxy listener multiplexing `<100 ms` `Dormant -> Active` wake forwarding,
//! 1-RTT `0x0A STREAM_RESUME` replay, `CoDel` AQM packet taps, and `session.attach` roles.

use std::collections::BTreeMap;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, HostId};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::SessionProxyController;
use crate::session_attach::{AttachMode, SessionAttachController};

const MAX_PROXY_FRAME: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum WireAttachMode {
    #[n(0)]
    Observer = 0,
    #[n(1)]
    CoDriver = 1,
    #[n(2)]
    ForkOnly = 2,
}

impl From<WireAttachMode> for AttachMode {
    fn from(v: WireAttachMode) -> Self {
        match v {
            WireAttachMode::Observer => AttachMode::Observer,
            WireAttachMode::CoDriver => AttachMode::CoDriver,
            WireAttachMode::ForkOnly => AttachMode::ForkOnly,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ResumedFrame {
    #[n(0)]
    pub seq: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum ProxyWireReq {
    #[n(0)]
    WakeAndForward {
        #[n(0)]
        entity_id: [u8; 32],
        #[cbor(n(1), with = "minicbor::bytes")]
        payload: Vec<u8>,
    },
    #[n(1)]
    StreamResume {
        #[n(0)]
        stream_id: [u8; 16],
        #[n(1)]
        ack_seq: u64,
        #[n(2)]
        resume_mac: [u8; 32],
    },
    #[n(2)]
    Attach {
        #[n(0)]
        session_id: [u8; 16],
        #[n(1)]
        actor: [u8; 32],
        #[n(2)]
        mode: WireAttachMode,
    },
    #[n(3)]
    SendInput {
        #[n(0)]
        session_id: [u8; 16],
        #[n(1)]
        actor: [u8; 32],
        #[cbor(n(2), with = "minicbor::bytes")]
        input: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum ProxyWireResp {
    #[n(0)]
    Forwarded {
        #[n(0)]
        wake_host_id: [u8; 32],
        #[n(1)]
        wake_elapsed_ms: u64,
        #[cbor(n(2), with = "minicbor::bytes")]
        response: Vec<u8>,
    },
    #[n(1)]
    Resumed {
        #[n(0)]
        frames: Vec<ResumedFrame>,
    },
    #[n(2)]
    Ack,
    #[n(3)]
    Error {
        #[n(0)]
        message: String,
    },
}

async fn write_frame<T: Encode<()>>(stream: &mut TcpStream, msg: &T) -> FabricResult<()> {
    let body =
        minicbor::to_vec(msg).map_err(|e| FabricError::InvalidState(format!("cbor encode: {e}")))?;
    let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| FabricError::Transport(format!("write len: {e}")))?;
    stream
        .write_all(&body)
        .await
        .map_err(|e| FabricError::Transport(format!("write body: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| FabricError::Transport(format!("flush frame: {e}")))
}

async fn read_frame<T: for<'b> Decode<'b, ()>>(stream: &mut TcpStream) -> FabricResult<T> {
    let mut len_b = [0u8; 4];
    stream
        .read_exact(&mut len_b)
        .await
        .map_err(|e| FabricError::Transport(format!("read len: {e}")))?;
    let len = usize::try_from(u32::from_be_bytes(len_b)).unwrap_or(0);
    if len == 0 || len > MAX_PROXY_FRAME {
        return Err(FabricError::InvalidState(format!(
            "invalid proxy wire frame len {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| FabricError::Transport(format!("read body: {e}")))?;
    minicbor::decode(&buf).map_err(|e| FabricError::InvalidState(format!("cbor decode: {e}")))
}

/// Live asynchronous TCP server driving `SessionProxyController` and `SessionAttachController`.
#[derive(Debug)]
pub struct LiveSleepProxyServer {
    proxy: Arc<SessionProxyController>,
    attach: Arc<SessionAttachController>,
    backends: Arc<RwLock<BTreeMap<EntityId, SocketAddr>>>,
    local_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl LiveSleepProxyServer {
    pub async fn start(
        proxy: Arc<SessionProxyController>,
        attach: Arc<SessionAttachController>,
        bind_addr: SocketAddr,
    ) -> FabricResult<Self> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| FabricError::Transport(format!("bind sleep proxy {bind_addr}: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("proxy local_addr: {e}")))?;
        let backends: Arc<RwLock<BTreeMap<EntityId, SocketAddr>>> =
            Arc::new(RwLock::new(BTreeMap::new()));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let p_bg = Arc::clone(&proxy);
        let a_bg = Arc::clone(&attach);
        let b_bg = Arc::clone(&backends);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    ch = stop_rx.changed() => {
                        if ch.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let p = Arc::clone(&p_bg);
                        let a = Arc::clone(&a_bg);
                        let b = Arc::clone(&b_bg);
                        tokio::spawn(async move {
                            let _ = handle_conn(stream, p, a, b).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            proxy,
            attach,
            backends,
            local_addr,
            stop_tx,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn controller(&self) -> &SessionProxyController {
        &self.proxy
    }

    pub fn attach_controller(&self) -> &SessionAttachController {
        &self.attach
    }

    pub fn register_backend(&self, entity_id: EntityId, addr: SocketAddr) {
        if let Ok(mut guard) = self.backends.write() {
            guard.insert(entity_id, addr);
        }
    }

    pub fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        self.task.abort();
    }
}

impl Drop for LiveSleepProxyServer {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.task.abort();
    }
}

/// Client helper invoking `LiveSleepProxyServer` over real TCP.
pub async fn send_wire_request(addr: SocketAddr, req: &ProxyWireReq) -> FabricResult<ProxyWireResp> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| FabricError::Transport(format!("connect sleep proxy {addr}: {e}")))?;
    write_frame(&mut stream, req).await?;
    read_frame(&mut stream).await
}

async fn handle_conn(
    mut stream: TcpStream,
    proxy: Arc<SessionProxyController>,
    attach: Arc<SessionAttachController>,
    backends: Arc<RwLock<BTreeMap<EntityId, SocketAddr>>>,
) -> FabricResult<()> {
    let req: ProxyWireReq = read_frame(&mut stream).await?;
    let resp = match req {
        ProxyWireReq::WakeAndForward { entity_id, payload } => {
            let ent = EntityId(entity_id);
            let t0 = BootTime::now();
            match proxy.wake_dormant_single_flight(ent, t0) {
                Err(msg) => ProxyWireResp::Error { message: msg },
                Ok((winner, _)) => {
                    let backend = backends.read().ok().and_then(|g| g.get(&ent).copied());
                    match backend {
                        None => ProxyWireResp::Error {
                            message: "no backend registered for entity_id".into(),
                        },
                        Some(addr) => match forward_to_backend(addr, &payload).await {
                            Err(e) => ProxyWireResp::Error {
                                message: e.to_string(),
                            },
                            Ok(response) => {
                                let t1 = BootTime::now();
                                let vip = proxy
                                    .session_vip(ent)
                                    .unwrap_or(Ipv6Addr::UNSPECIFIED);
                                let _ = proxy.inspect_and_enqueue_codel(
                                    vip,
                                    t0,
                                    t1,
                                    true,
                                    payload.len(),
                                );
                                ProxyWireResp::Forwarded {
                                    wake_host_id: winner.0,
                                    wake_elapsed_ms: t1.saturating_sub_ms(t0),
                                    response,
                                }
                            }
                        },
                    }
                }
            }
        }
        ProxyWireReq::StreamResume {
            stream_id,
            ack_seq,
            resume_mac,
        } => match proxy.resume_stream_1rtt(stream_id, &resume_mac, ack_seq) {
            Ok(frames) => ProxyWireResp::Resumed {
                frames: frames
                    .into_iter()
                    .map(|(seq, payload)| ResumedFrame { seq, payload })
                    .collect(),
            },
            Err(msg) => ProxyWireResp::Error { message: msg },
        },
        ProxyWireReq::Attach {
            session_id,
            actor,
            mode,
        } => match attach.attach(session_id, HostId(actor), mode.into()) {
            Ok(()) => ProxyWireResp::Ack,
            Err(e) => ProxyWireResp::Error {
                message: e.to_string(),
            },
        },
        ProxyWireReq::SendInput {
            session_id,
            actor,
            input,
        } => match attach.send_input(session_id, HostId(actor), &input, BootTime::now()) {
            Ok(()) => ProxyWireResp::Ack,
            Err(e) => ProxyWireResp::Error {
                message: e.to_string(),
            },
        },
    };
    write_frame(&mut stream, &resp).await
}

async fn forward_to_backend(addr: SocketAddr, payload: &[u8]) -> FabricResult<Vec<u8>> {
    let probe = TcpStream::connect(addr)
        .await
        .map_err(|e| FabricError::Transport(format!("probe backend {addr}: {e}")))?;
    drop(probe);
    let mut cli = TcpStream::connect(addr)
        .await
        .map_err(|e| FabricError::Transport(format!("connect backend {addr}: {e}")))?;
    cli.write_all(payload)
        .await
        .map_err(|e| FabricError::Transport(format!("write backend: {e}")))?;
    cli.shutdown()
        .await
        .map_err(|e| FabricError::Transport(format!("shutdown backend write: {e}")))?;
    let mut reply = Vec::new();
    cli.read_to_end(&mut reply)
        .await
        .map_err(|e| FabricError::Transport(format!("read backend reply: {e}")))?;
    Ok(reply)
}
