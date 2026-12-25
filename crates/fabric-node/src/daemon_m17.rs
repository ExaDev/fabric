//! Milestone M17 daemon methods:
//! - Warm peer slot pool maintenance with automatic PSI/headroom collapse
//! - Distributed 64 KiB remote-RAM overflow swap extent store (`SwapPutExtent`/`Get`/`Discard`)
//! - PSI-aware peer selection for transparent depth-1 `remexec` offload
//! - Async peer-to-peer `pipefs` cut-through (`PipeExec` / `PipeCutThrough`)
//! - Cross-host UDP exchange and `AF_UNIX` stream relay for `sockbridge`

use std::time::Duration;

use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
#[cfg(unix)]
use tokio::net::UnixStream;

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, write_framed_bytes};

/// Fixed 64 KiB extent granularity for distributed remote-RAM overflow swap.
pub const SWAP_EXTENT_BYTES: u64 = 64 * 1024;
/// Maximum resident swap extents held per daemon node (`16384 * 64 KiB = 1 GiB`).
pub const MAX_SWAP_EXTENTS_PER_NODE: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct SwapPutReq {
    #[n(0)]
    pub extent_idx: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub data: Vec<u8>,
}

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

fn store_len_hint(within: usize, take: usize) -> bool {
    within == 0 && take == SWAP_EXTENT_BYTES as usize
}

/// Deterministic ring selection for a 64 KiB swap extent across cluster peers.
pub fn select_swap_extent_owner(extent_idx: u64, ring: &[HostId]) -> Option<HostId> {
    if ring.is_empty() {
        return None;
    }
    let mut best: Option<(u64, HostId)> = None;
    for &hid in ring {
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/swap-extent/v1");
        h.update(&extent_idx.to_le_bytes());
        h.update(&hid.0);
        let d = h.finalize();
        let score = u64::from_le_bytes(d.as_bytes()[0..8].try_into().unwrap_or([0; 8]));
        if best.is_none_or(|(bs, bh)| score > bs || (score == bs && hid < bh)) {
            best = Some((score, hid));
        }
    }
    best.map(|(_, h)| h)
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
            PeerFrameOp::SwapPutExtent => {
                let res = async {
                    let req: SwapPutReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode SwapPutReq: {e}")))?;
                    let mut store = self.swap_extents.lock().await;
                    if !store.contains_key(&req.extent_idx) && store.len() >= MAX_SWAP_EXTENTS_PER_NODE {
                        return Err(FabricError::Denied("swap extent store at capacity".into()));
                    }
                    store.insert(req.extent_idx, req.data);
                    Ok((PeerFrameOp::Ack, Vec::new()))
                }
                .await;
                Some(res)
            }
            PeerFrameOp::SwapGetExtent => {
                let res = async {
                    let extent_idx: u64 = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode SwapGetExtent: {e}")))?;
                    let data = self
                        .swap_extents
                        .lock()
                        .await
                        .get(&extent_idx)
                        .cloned()
                        .unwrap_or_default();
                    Ok((PeerFrameOp::SwapGetExtent, data))
                }
                .await;
                Some(res)
            }
            PeerFrameOp::SwapDiscardExtent => {
                let res = async {
                    let extent_idx: u64 = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode SwapDiscardExtent: {e}"))
                    })?;
                    self.swap_extents.lock().await.remove(&extent_idx);
                    Ok((PeerFrameOp::Ack, Vec::new()))
                }
                .await;
                Some(res)
            }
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

    async fn swap_ring_peers(&self) -> (Vec<HostId>, Vec<PeerEntry>) {
        let peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        let mut ring = Vec::with_capacity(peers.len() + 1);
        for p in &peers {
            ring.push(p.meta.host_id);
        }
        if ring.is_empty() {
            ring.push(self.identity.host_id);
        }
        ring.sort();
        (ring, peers)
    }

    pub(crate) async fn swap_write_range(&self, offset: u64, data: &[u8]) -> FabricResult<()> {
        let (ring, _peers) = self.swap_ring_peers().await;
        let has_remote_peers = ring.len() > 1;
        let mut store = self.swap_extents.lock().await;
        let mut dirty_batch = Vec::new();
        let mut cur = offset;
        let mut pos = 0usize;
        while pos < data.len() {
            let ext_idx = cur / SWAP_EXTENT_BYTES;
            let within = (cur % SWAP_EXTENT_BYTES) as usize;
            let take = (SWAP_EXTENT_BYTES as usize - within).min(data.len() - pos);
            let owner = select_swap_extent_owner(ext_idx, &ring).unwrap_or(self.identity.host_id);
            let entry = store.entry(ext_idx).or_insert_with(|| {
                if store_len_hint(within, take) {
                    vec![0u8; within + take]
                } else {
                    vec![0u8; SWAP_EXTENT_BYTES as usize]
                }
            });
            if entry.len() < within + take {
                entry.resize(within + take, 0);
            }
            entry[within..within + take].copy_from_slice(&data[pos..pos + take]);
            if has_remote_peers && owner != self.identity.host_id {
                dirty_batch.push(ext_idx);
            }
            cur = cur.saturating_add(take as u64);
            pos += take;
        }
        drop(store);
        if !dirty_batch.is_empty() {
            let mut dirty = self.dirty_swap_extents.lock().await;
            dirty.extend(dirty_batch);
        }
        Ok(())
    }

    /// Flush coalesced dirty 64 KiB swap extents asynchronously to their ring owner peers.
    pub(crate) async fn flush_dirty_swap_extents_once(&self) {
        const MAX_FLUSH_BATCH: usize = 64;
        const EVICT_HIGH_WATER: usize = MAX_SWAP_EXTENTS_PER_NODE / 2;

        let batch: Vec<u64> = {
            let mut dirty = self.dirty_swap_extents.lock().await;
            if dirty.is_empty() {
                return;
            }
            let take_ids: Vec<u64> = dirty.iter().copied().take(MAX_FLUSH_BATCH).collect();
            for id in &take_ids {
                dirty.remove(id);
            }
            take_ids
        };

        let (ring, peers) = self.swap_ring_peers().await;
        if peers.is_empty() {
            return;
        }
        let mut replicated = 0usize;
        let mut requeue = Vec::new();
        for ext_idx in batch {
            let owner = select_swap_extent_owner(ext_idx, &ring).unwrap_or(self.identity.host_id);
            if owner == self.identity.host_id {
                continue;
            }
            let Some(data) = self.swap_extents.lock().await.get(&ext_idx).cloned() else {
                continue;
            };
            let Some(peer) = peers.iter().find(|p| p.meta.host_id == owner) else {
                continue;
            };
            let Ok(enc) = minicbor::to_vec(&SwapPutReq { extent_idx: ext_idx, data }) else {
                continue;
            };
            match self
                .call_peer_entry(peer, PeerFrameOp::SwapPutExtent, enc)
                .await
            {
                Ok(_) => {
                    replicated = replicated.saturating_add(1);
                    let mut store = self.swap_extents.lock().await;
                    if store.len() > EVICT_HIGH_WATER {
                        store.remove(&ext_idx);
                    }
                }
                Err(_) => {
                    requeue.push(ext_idx);
                }
            }
        }
        if !requeue.is_empty() {
            let mut dirty = self.dirty_swap_extents.lock().await;
            dirty.extend(requeue);
        }
        if replicated >= 16 {
            eprintln!("fabricd: replicated {replicated} swap extent(s) to peer RAM");
        }
    }

    pub(crate) async fn swap_read_range(&self, offset: u64, len: usize) -> FabricResult<Vec<u8>> {
        let (ring, peers) = self.swap_ring_peers().await;
        let mut out = vec![0u8; len];
        let mut cur = offset;
        let mut pos = 0usize;
        while pos < len {
            let ext_idx = cur / SWAP_EXTENT_BYTES;
            let within = (cur % SWAP_EXTENT_BYTES) as usize;
            let take = (SWAP_EXTENT_BYTES as usize - within).min(len - pos);
            let local_hit = self.swap_extents.lock().await.get(&ext_idx).cloned();
            let existing = match local_hit {
                Some(v) => v,
                None => {
                    let owner =
                        select_swap_extent_owner(ext_idx, &ring).unwrap_or(self.identity.host_id);
                    if owner == self.identity.host_id {
                        Vec::new()
                    } else {
                        self.swap_get_extent(owner, &peers, ext_idx).await?
                    }
                }
            };
            if within < existing.len() {
                let avail = (existing.len() - within).min(take);
                out[pos..pos + avail].copy_from_slice(&existing[within..within + avail]);
            }
            cur = cur.saturating_add(take as u64);
            pos += take;
        }
        Ok(out)
    }

    pub(crate) async fn swap_discard_range(&self, offset: u64, len: u64) -> FabricResult<()> {
        let (ring, peers) = self.swap_ring_peers().await;
        let start_ext = offset / SWAP_EXTENT_BYTES;
        let end_ext = offset.saturating_add(len.saturating_sub(1)) / SWAP_EXTENT_BYTES;
        let mut remote_discards = Vec::new();
        {
            let mut store = self.swap_extents.lock().await;
            let mut dirty = self.dirty_swap_extents.lock().await;
            for ext_idx in start_ext..=end_ext {
                store.remove(&ext_idx);
                dirty.remove(&ext_idx);
                let owner =
                    select_swap_extent_owner(ext_idx, &ring).unwrap_or(self.identity.host_id);
                if owner != self.identity.host_id {
                    if let Some(peer) = peers.iter().find(|p| p.meta.host_id == owner) {
                        remote_discards.push((peer.clone(), ext_idx));
                    }
                }
            }
        }
        for (peer, ext_idx) in remote_discards {
            let daemon = self.clone();
            tokio::spawn(async move {
                if let Ok(enc) = minicbor::to_vec(ext_idx) {
                    let _ = daemon
                        .call_peer_entry(&peer, PeerFrameOp::SwapDiscardExtent, enc)
                        .await;
                }
            });
        }
        Ok(())
    }

    #[allow(dead_code)]
    async fn swap_put_extent(
        &self,
        owner: HostId,
        peers: &[PeerEntry],
        extent_idx: u64,
        data: Vec<u8>,
    ) -> FabricResult<()> {
        if owner == self.identity.host_id {
            let mut store = self.swap_extents.lock().await;
            if !store.contains_key(&extent_idx) && store.len() >= MAX_SWAP_EXTENTS_PER_NODE {
                return Err(FabricError::Denied("local swap extent store full".into()));
            }
            store.insert(extent_idx, data);
            return Ok(());
        }
        let Some(peer) = peers.iter().find(|p| p.meta.host_id == owner) else {
            self.swap_extents.lock().await.insert(extent_idx, data);
            return Ok(());
        };
        let enc = minicbor::to_vec(&SwapPutReq {
            extent_idx,
            data: data.clone(),
        })
        .map_err(|e| FabricError::InvalidState(format!("encode SwapPutReq: {e}")))?;
        if self
            .call_peer_entry(peer, PeerFrameOp::SwapPutExtent, enc)
            .await
            .is_err()
        {
            // Fall back cleanly to local memory extent map so guest never panics on swap I/O.
            self.swap_extents.lock().await.insert(extent_idx, data);
        }
        Ok(())
    }

    async fn swap_get_extent(
        &self,
        owner: HostId,
        peers: &[PeerEntry],
        extent_idx: u64,
    ) -> FabricResult<Vec<u8>> {
        if owner == self.identity.host_id {
            return Ok(self
                .swap_extents
                .lock()
                .await
                .get(&extent_idx)
                .cloned()
                .unwrap_or_default());
        }
        if let Some(peer) = peers.iter().find(|p| p.meta.host_id == owner) {
            if let Ok(enc) = minicbor::to_vec(extent_idx) {
                if let Ok(resp) = self
                    .call_peer_entry(peer, PeerFrameOp::SwapGetExtent, enc)
                    .await
                {
                    if !resp.payload.is_empty() {
                        return Ok(resp.payload);
                    }
                }
            }
        }
        Ok(self
            .swap_extents
            .lock()
            .await
            .get(&extent_idx)
            .cloned()
            .unwrap_or_default())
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
        req: GuestFleetReq,
        stream: &mut UnixStream,
    ) -> Result<bool, FabricError> {
        match req {
            GuestFleetReq::SwapWrite { offset, data } => {
                let resp = match self.swap_write_range(offset, &data).await {
                    Ok(()) => GuestFleetResp::SwapAck,
                    Err(e) => GuestFleetResp::Error {
                        message: e.to_string(),
                    },
                };
                if let Ok(b) = minicbor::to_vec(&resp) {
                    let _ = write_framed_bytes(stream, &b).await;
                }
                Ok(true)
            }
            GuestFleetReq::SwapRead { offset, len } => {
                let resp = match self.swap_read_range(offset, len as usize).await {
                    Ok(data) => GuestFleetResp::SwapData(data),
                    Err(e) => GuestFleetResp::Error {
                        message: e.to_string(),
                    },
                };
                if let Ok(b) = minicbor::to_vec(&resp) {
                    let _ = write_framed_bytes(stream, &b).await;
                }
                Ok(true)
            }
            GuestFleetReq::SwapDiscard { offset, len } => {
                let resp = match self.swap_discard_range(offset, u64::from(len)).await {
                    Ok(()) => GuestFleetResp::SwapAck,
                    Err(e) => GuestFleetResp::Error {
                        message: e.to_string(),
                    },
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
            GuestFleetReq::SwapStream => {
                let _ = self.handle_swap_stream(stream).await;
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

    /// Serve a persistent raw binary NBD remote-RAM swap stream after `GuestFleetReq::SwapStream`.
    #[cfg(unix)]
    pub(crate) async fn handle_swap_stream(&self, stream: &mut UnixStream) -> FabricResult<()> {
        const MAX_SWAP_FRAME_BYTES: usize = 4 * 1024 * 1024;
        if let Ok(b) = minicbor::to_vec(&GuestFleetResp::StreamReady) {
            write_framed_bytes(stream, &b).await?;
        }
        let mut req_hdr = [0u8; 13];
        let mut req_buf = Vec::new();
        loop {
            match stream.read_exact(&mut req_hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(FabricError::Transport(format!("swap stream read hdr: {e}"))),
            }
            let op = req_hdr[0];
            let offset = u64::from_le_bytes(req_hdr[1..9].try_into().unwrap_or([0; 8]));
            let len = u32::from_le_bytes(req_hdr[9..13].try_into().unwrap_or([0; 4])) as usize;
            if len > MAX_SWAP_FRAME_BYTES {
                let _ = stream.write_all(&[1, 0, 0, 0, 0]).await;
                let _ = stream.flush().await;
                return Err(FabricError::Denied("swap frame exceeds 4 MiB limit".into()));
            }
            match op {
                0 => match self.swap_read_range(offset, len).await {
                    Ok(data) => {
                        let mut rhdr = [0u8; 5];
                        rhdr[0] = 0;
                        rhdr[1..5]
                            .copy_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_le_bytes());
                        stream
                            .write_all(&rhdr)
                            .await
                            .map_err(|e| FabricError::Transport(format!("swap read hdr: {e}")))?;
                        if !data.is_empty() {
                            stream.write_all(&data).await.map_err(|e| {
                                FabricError::Transport(format!("swap read body: {e}"))
                            })?;
                        }
                        stream
                            .flush()
                            .await
                            .map_err(|e| FabricError::Transport(format!("swap read flush: {e}")))?;
                    }
                    Err(_) => {
                        let _ = stream.write_all(&[1, 0, 0, 0, 0]).await;
                        let _ = stream.flush().await;
                    }
                },
                1 => {
                    req_buf.resize(len, 0);
                    if len > 0 {
                        stream.read_exact(&mut req_buf).await.map_err(|e| {
                            FabricError::Transport(format!("swap write body: {e}"))
                        })?;
                    }
                    let status = u8::from(self.swap_write_range(offset, &req_buf).await.is_err());
                    let _ = stream.write_all(&[status, 0, 0, 0, 0]).await;
                    let _ = stream.flush().await;
                }
                2 => {
                    let status =
                        u8::from(self.swap_discard_range(offset, len as u64).await.is_err());
                    let _ = stream.write_all(&[status, 0, 0, 0, 0]).await;
                    let _ = stream.flush().await;
                }
                _ => {
                    let _ = stream.write_all(&[1, 0, 0, 0, 0]).await;
                    let _ = stream.flush().await;
                    return Err(FabricError::InvalidState(format!("unknown swap op {op}")));
                }
            }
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
