//! Milestone M17 daemon methods:
//! - Warm peer slot pool maintenance with automatic PSI/headroom collapse
//! - PSI-aware peer selection for transparent depth-1 `remexec` offload
//! - Async peer-to-peer `pipefs` cut-through (`PipeExec` / `PipeCutThrough`)
//! - Cross-host UDP exchange and `AF_UNIX` stream relay for `sockbridge`

use std::time::Duration;

use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::net::UdpSocket;
#[cfg(unix)]
use tokio::net::UnixStream;

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, write_framed_bytes};

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct UdpExchangeReq {
    #[n(0)]
    pub port: u16,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct PipeStageReq {
    #[n(0)]
    pub argv: Vec<String>,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub stdin: Vec<u8>,
    #[n(2)]
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct PipeStageResp {
    #[n(0)]
    pub executed_on_node: String,
    #[n(1)]
    pub exit_code: i32,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub stdout: Vec<u8>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub stderr: Vec<u8>,
}

/// Score a peer for transparent offloading: prefer healthy (non-stalled) peers, warm slots,
/// lower PSI bucket, and higher free memory (`M22-5`).
pub fn score_offload_peer(
    warm_slots_ready: u32,
    psi_cpu_bp: u32,
    psi_mem_bp: u32,
    mem_free_bytes: u64,
) -> (u8, u8, u32, std::cmp::Reverse<u64>) {
    let warm_rank = u8::from(warm_slots_ready == 0);
    let psi_sum = psi_cpu_bp.saturating_add(psi_mem_bp);
    (
        u8::from(psi_sum >= 2_500),
        warm_rank,
        psi_sum / 500,
        std::cmp::Reverse(mem_free_bytes),
    )
}

/// Return `true` when host memory headroom / PSI requires collapsing warm peer slots.
pub fn should_collapse_warm_pool(mem_free_bytes: u64, mem_total_bytes: u64, psi_mem_bp: u32) -> bool {
    if psi_mem_bp >= 1_000 {
        return true;
    }
    mem_total_bytes > 0
        && mem_free_bytes < 4 * 1024 * 1024 * 1024
        && mem_free_bytes.saturating_mul(100) / mem_total_bytes < 15
}

impl FabricDaemon {
    /// Maintain local warm peer microVM slot reservations, collapsing automatically under pressure.
    pub(crate) async fn maintain_warm_pool_once(&self) {
        let mem_free = crate::workspace::probe_mem_free_bytes();
        let psi_mem = crate::workspace::probe_psi_some_avg10_bp("/proc/pressure/memory");
        let collapse = should_collapse_warm_pool(mem_free, self.host_caps.mem_total_bytes, psi_mem);
        let target = if collapse { 0 } else { self.warm_pool_size };
        let mut slots = self.warm_slots.lock().await;
        if slots.len() > target {
            slots.truncate(target);
        }
        while slots.len() < target {
            let idx = slots.len();
            slots.push(format!("warm-{}-{}", self.identity.node_name, idx));
        }
        drop(slots);
        if collapse {
            self.collapse_warm_peer_vms().await;
        }
    }

    pub(crate) async fn handle_m17_peer_op(
        &self,
        op: PeerFrameOp,
        payload: &[u8],
    ) -> Option<FabricResult<(PeerFrameOp, Vec<u8>)>> {
        match op {
            PeerFrameOp::PipeCutThrough => {
                let res = async {
                    let req: PipeStageReq = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode PipeStageReq: {e}"))
                    })?;
                    let out = self.run_local_pipe_stage(&req).await?;
                    let enc = minicbor::to_vec(&out).map_err(|e| {
                        FabricError::InvalidState(format!("encode PipeStageResp: {e}"))
                    })?;
                    Ok((PeerFrameOp::PipeCutThrough, enc))
                }
                .await;
                Some(res)
            }
            PeerFrameOp::UdpExchangeRemote => {
                let res = async {
                    let req: UdpExchangeReq = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode UdpExchangeReq: {e}"))
                    })?;
                    let sock = UdpSocket::bind("127.0.0.1:0")
                        .await
                        .map_err(|e| FabricError::Transport(format!("bind udp relay: {e}")))?;
                    sock.send_to(&req.payload, ("127.0.0.1", req.port))
                        .await
                        .map_err(|e| FabricError::Transport(format!("udp send: {e}")))?;
                    let mut buf = [0u8; 4096];
                    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
                        .await
                        .map_err(|_| FabricError::Transport("udp exchange timed out".into()))?
                        .map_err(|e| FabricError::Transport(format!("udp recv: {e}")))?;
                    Ok((PeerFrameOp::UdpExchangeRemote, buf[..n].to_vec()))
                }
                .await;
                Some(res)
            }
            PeerFrameOp::UnixConnectRemote => {
                // Handled by raw upgrade path in daemon.rs when full stream bridging is requested.
                None
            }
            _ => None,
        }
    }

    async fn run_local_pipe_stage(&self, req: &PipeStageReq) -> FabricResult<PipeStageResp> {
        use tokio::io::AsyncWriteExt;
        use tokio::process::Command;

        let Some((prog, args)) = req.argv.split_first() else {
            return Err(FabricError::InvalidState("empty pipe stage argv".into()));
        };
        let mut child = Command::new(prog)
            .args(args)
            .env("FABRIC_REMEXEC_DEPTH", "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| FabricError::Transport(format!("spawn pipe stage {prog}: {e}")))?;
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(&req.stdin).await;
            let _ = sin.shutdown().await;
        }
        let timeout = Duration::from_secs(req.timeout_secs.clamp(1, 60));
        let output = tokio::time::timeout(timeout, child.wait_with_output())
            .await
            .map_err(|_| FabricError::Transport("pipe stage timed out".into()))?
            .map_err(|e| FabricError::Transport(format!("pipe stage wait: {e}")))?;
        Ok(PipeStageResp {
            executed_on_node: self.identity.node_name.clone(),
            exit_code: output.status.code().unwrap_or(1),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    /// Choose the best peer for transparent depth-1 offload using warm slots, PSI, and free memory.
    pub(crate) async fn select_best_offload_peer(&self, arch: Option<&str>) -> Option<PeerEntry> {
        let inflight = self
            .inflight_offloads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        if let Some(a) = arch {
            peers.retain(|p| p.meta.arch == a);
        }
        peers.sort_by_key(|p| {
            let linux_rank = u8::from(p.meta.os != "linux");
            let busy = inflight.get(&p.meta.host_id).copied().unwrap_or(0);
            let score = score_offload_peer(
                p.meta.warm_slots_ready.unwrap_or(0),
                p.meta.psi_cpu_some_avg10_bp.unwrap_or(0),
                p.meta.psi_mem_some_avg10_bp.unwrap_or(0),
                p.meta.mem_free_bytes.unwrap_or(0),
            );
            (linux_rank, busy, score)
        });
        peers.into_iter().next()
    }

    /// Handle M17 `GuestFleetReq` variants (`Swap*`, `PipeExec`, `FleetUdpExchange`, `FleetUnixConnect`).
    #[cfg(unix)]
    pub(crate) async fn handle_m17_guest_req(
        &self,
        vm_id_hex: Option<&str>,
        req: GuestFleetReq,
        stream: &mut UnixStream,
    ) -> Result<bool, FabricError> {
        match req {
            swap @ (GuestFleetReq::SwapWrite { .. }
            | GuestFleetReq::SwapRead { .. }
            | GuestFleetReq::SwapDiscard { .. }
            | GuestFleetReq::SwapStream) => {
                let Some(vm_id_hex) = vm_id_hex else {
                    return Err(FabricError::Denied("swap belongs to a VM, and this stream has none".into()));
                };
                if matches!(swap, GuestFleetReq::SwapStream) {
                    self.serve_swap_stream(vm_id_hex, stream).await?;
                    return Ok(true);
                }
                let resp = match self.serve_swap_request(vm_id_hex, swap).await {
                    Ok(resp) => resp,
                    Err(e) => GuestFleetResp::Error { message: e.to_string() },
                };
                if let Ok(b) = minicbor::to_vec(&resp) {
                    let _ = write_framed_bytes(stream, &b).await;
                }
                Ok(true)
            }
            GuestFleetReq::PipeExec {
                stages,
                peer_a,
                peer_b,
                ..
            } => {
                let resp = self.execute_pipe_cut_through(stages, [peer_a, peer_b]).await;
                if let Ok(b) = minicbor::to_vec(&resp) {
                    let _ = write_framed_bytes(stream, &b).await;
                }
                Ok(true)
            }
            GuestFleetReq::FleetUdpExchange {
                peer,
                port,
                payload,
                ..
            } => {
                let resp = match self.resolve_target_peer(&peer).await {
                    Ok(p) => {
                        let enc = minicbor::to_vec(&UdpExchangeReq { port, payload })
                            .unwrap_or_default();
                        match self
                            .call_peer_entry(&p, PeerFrameOp::UdpExchangeRemote, enc)
                            .await
                        {
                            Ok(reply) => GuestFleetResp::UdpReply(reply.payload),
                            Err(e) => GuestFleetResp::Error {
                                message: e.to_string(),
                            },
                        }
                    }
                    Err(e) => GuestFleetResp::Error {
                        message: e.to_string(),
                    },
                };
                if let Ok(b) = minicbor::to_vec(&resp) {
                    let _ = write_framed_bytes(stream, &b).await;
                }
                Ok(true)
            }
            GuestFleetReq::FleetUnixConnect { sun_path, .. } => {
                match UnixStream::connect(&sun_path).await {
                    Ok(mut target) => {
                        if let Ok(b) = minicbor::to_vec(&GuestFleetResp::StreamReady) {
                            let _ = write_framed_bytes(stream, &b).await;
                        }
                        let _ = tokio::io::copy_bidirectional(stream, &mut target).await;
                    }
                    Err(e) => {
                        if let Ok(b) = minicbor::to_vec(&GuestFleetResp::Error {
                            message: format!("unix connect {sun_path}: {e}"),
                        }) {
                            let _ = write_framed_bytes(stream, &b).await;
                        }
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Where a stage of a pipe runs, with the first stage on the node `first`, or `None` for the first stage itself. The first of `peers` is for the first stage, and the second for the others. This host if there is no peer for it.
    pub(crate) async fn pipe_stage_peer(
        &self,
        peers: &[Option<String>; 2],
        first: Option<&String>,
    ) -> Option<PeerEntry> {
        let [peer_a, peer_b] = peers;
        match (first, peer_a, peer_b) {
            (None, Some(peer), _) | (Some(_), _, Some(peer)) => self.resolve_target_peer(peer).await.ok(),
            (None, None, _) => self.select_best_offload_peer(None).await,
            (Some(first), _, None) => {
                let peers = self.peers.lock().await;
                peers.values().find(|p| p.meta.node_name != *first).cloned()
            }
        }
    }

    async fn execute_pipe_cut_through(
        &self,
        stages: Vec<Vec<String>>,
        peers: [Option<String>; 2],
    ) -> GuestFleetResp {
        let mut data = Vec::new();
        let mut nodes = Vec::new();
        let mut stderr_all = Vec::new();
        let mut exit_code = 0i32;

        for argv in stages {
            let target_opt = self.pipe_stage_peer(&peers, nodes.first()).await;
            let req = PipeStageReq {
                argv,
                stdin: data,
                timeout_secs: 30,
            };
            let stage_res = match target_opt {
                Some(peer) => {
                    let enc = minicbor::to_vec(&req).unwrap_or_default();
                    match self
                        .call_peer_entry(&peer, PeerFrameOp::PipeCutThrough, enc)
                        .await
                    {
                        Ok(r) => minicbor::decode::<PipeStageResp>(&r.payload).map_err(|e| {
                            FabricError::InvalidState(format!("decode PipeStageResp: {e}"))
                        }),
                        Err(e) => Err(e),
                    }
                }
                None => self.run_local_pipe_stage(&req).await,
            };
            match stage_res {
                Ok(out) => {
                    nodes.push(out.executed_on_node);
                    stderr_all.extend_from_slice(&out.stderr);
                    data = out.stdout;
                    exit_code = out.exit_code;
                }
                Err(e) => {
                    return GuestFleetResp::Error {
                        message: e.to_string(),
                    };
                }
            }
        }

        GuestFleetResp::ExecResult {
            executed_on_node: nodes.join("|"),
            exit_code,
            stdout: data,
            stderr: stderr_all,
        }
    }
}
