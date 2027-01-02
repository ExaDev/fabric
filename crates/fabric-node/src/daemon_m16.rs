//! Milestone M16 daemon methods: batched/deduplicated CAS, GF(256) durable `(k, m)` VM disk
//! sync/reconstruction, multi-path peer RPC dialing, Layer 6 `fabric-proxy` SSH proxying,
//! `ClusterVmLease` gossip, `standby_shadow` pre-sync, and `T_max` automatic host-loss failover.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fabric_schema::clock::BootTime;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp};
use fabric_schema::identity::{EndpointRecord, HostId};
use fabric_schema::lease::Digest32;
use fabric_schema::shadow_timing::SHADOW_RECOVERY_LIMIT_MS;
use fabric_traits::{FabricError, FabricResult, QosClass};
use minicbor::{Decode, Encode};
use overwire::{VipMovedRecord, derive_vm_vip};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

#[cfg(unix)]
use tokio::net::UnixStream;

use crate::daemon::{
    DaemonVmInfo, FabricDaemon, PeerEntry, PeerFrameEnvelope, PeerFrameOp, read_framed_bytes,
    sign_peer_frame, write_framed_bytes,
};
use crate::durable_disk::{
    CasChunkEntry, CasGetChunkBatchReq, CasGetChunkBatchResp, CasHasChunksReq, CasHasChunksResp,
    CasPutChunkBatchReq, DEFAULT_PARITY_K, DEFAULT_PARITY_M, DURABLE_BLOCK_SIZE, DiskRootManifest,
    DiskShardGetReq, DiskShardPayload, MAX_CAS_BATCH_CHUNKS, rs_decode_block, rs_encode_block,
};
use crate::failover::{
    ClusterVmLease, DEFAULT_VM_LEASE_TTL_MS, elect_standby_shadow,
    remote_lease_blocks_local_boot, should_take_over_expired_lease,
};
use crate::lease_grant::{AUTHORITIES, LeaseKey};
use crate::vm_lease::{Decided, vm_key};
use crate::workload_groups::WorkloadGroup;
#[cfg(unix)]
use crate::output_hold::HeldStream;
use crate::peer_link::check_sender;
#[cfg(unix)]
use crate::peer_link::PeerStream;
#[cfg(unix)]
use crate::resumable::{GuestReader, GuestWriter, new_stream_id};
use crate::ssh_proxy::{VmTcpProxyReq, derive_vm_mac};
#[cfg(target_os = "macos")]
use crate::ssh_proxy::{format_mac, parse_macos_dhcpd_lease_ip};

fn is_all_zero_block(buf: &[u8]) -> bool {
    buf.iter().all(|&b| b == 0)
}

fn hash_file_blocks(path: &std::path::Path) -> FabricResult<(u64, Vec<Digest32>)> {
    let mut f = File::open(path)
        .map_err(|e| FabricError::Transport(format!("open disk {}: {e}", path.display())))?;
    let meta = f
        .metadata()
        .map_err(|e| FabricError::Transport(format!("stat disk {}: {e}", path.display())))?;
    let mut buf = vec![0u8; DURABLE_BLOCK_SIZE];
    let mut out = Vec::new();
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| FabricError::Transport(format!("read disk {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        out.push(Digest32(*blake3::hash(&buf[..n]).as_bytes()));
    }
    Ok((meta.len(), out))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct ClusterLeaseSyncPayload {
    #[n(0)]
    pub leases: Vec<ClusterVmLease>,
    #[n(1)]
    pub vips: Vec<VipMovedRecord>,
    /// Who decides on each lease that the sender knows of. None from a host that does not know of them.
    #[cbor(n(2), default)]
    pub decided: Vec<(LeaseKey, Decided)>,
    #[cbor(n(3), default)]
    pub groups: Vec<WorkloadGroup>,
    /// All endpoints of the sender, in place of those that it announced before. `None` if this is not about them.
    #[n(4)]
    pub endpoints: Option<Vec<EndpointRecord>>,
}

impl FabricDaemon {
    /// Replicate a set of unique CAS chunks (plus manifest) to one peer using `CasHasChunks`
    /// deduplication and batched `CasPutChunkBatch` uploads (falling back cleanly to legacy
    /// single-chunk `CasPutChunk` if the peer does not support batch ops).
    pub(crate) async fn replicate_chunks_batched_to_peer(
        &self,
        peer: &PeerEntry,
        digests: &[Digest32],
    ) -> FabricResult<u32> {
        let mut unique = Vec::new();
        let mut seen = BTreeSet::new();
        for &d in digests {
            if seen.insert(d.0) {
                unique.push(d);
            }
        }
        if unique.is_empty() {
            return Ok(0);
        }

        let mut missing: Vec<Digest32> = Vec::new();
        let mut batch_supported = true;
        for chunk_ids in unique.chunks(MAX_CAS_BATCH_CHUNKS * 4) {
            let req = CasHasChunksReq {
                digests: chunk_ids.to_vec(),
            };
            let req_bytes = minicbor::to_vec(&req)
                .map_err(|e| FabricError::InvalidState(format!("encode CasHasChunks: {e}")))?;
            match self
                .call_peer_entry(peer, PeerFrameOp::CasHasChunks, req_bytes)
                .await
            {
                Ok(resp) => {
                    let parsed: CasHasChunksResp = minicbor::decode(&resp.payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode CasHasChunksResp: {e}"))
                    })?;
                    let present: BTreeSet<[u8; 32]> =
                        parsed.present.into_iter().map(|d| d.0).collect();
                    for &d in chunk_ids {
                        if !present.contains(&d.0) {
                            missing.push(d);
                        }
                    }
                }
                Err(FabricError::Unsupported(_)) => {
                    batch_supported = false;
                    missing = unique.clone();
                    break;
                }
                Err(e) => return Err(e),
            }
        }

        if missing.is_empty() {
            return Ok(0);
        }

        if batch_supported {
            let mut uploaded = 0u32;
            for group in missing.chunks(MAX_CAS_BATCH_CHUNKS) {
                let mut entries = Vec::with_capacity(group.len());
                for &d in group {
                    let data = self.chunk_here(d).await?;
                    entries.push(CasChunkEntry { digest: d, data });
                }
                let count = entries.len() as u32;
                let payload = minicbor::to_vec(&CasPutChunkBatchReq { entries }).map_err(|e| {
                    FabricError::InvalidState(format!("encode CasPutChunkBatch: {e}"))
                })?;
                self.call_peer_entry(peer, PeerFrameOp::CasPutChunkBatch, payload)
                    .await?;
                uploaded = uploaded.saturating_add(count);
            }
            return Ok(uploaded);
        }

        for &d in &missing {
            let raw = self.chunk_here(d).await?;
            self.push_chunk_to_addr(&peer.connect_addr, d, raw).await?;
        }
        Ok(missing.len() as u32)
    }

    /// Handle M16 CAS-batch, durable disk shard/root, and cluster-lease peer frames.
    pub(crate) async fn handle_m16_peer_op(
        &self,
        sender_host_id: HostId,
        op: PeerFrameOp,
        payload: &[u8],
    ) -> Option<FabricResult<(PeerFrameOp, Vec<u8>)>> {
        match op {
            PeerFrameOp::CasHasChunks => Some(
                async {
                    let req: CasHasChunksReq = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode CasHasChunksReq: {e}"))
                    })?;
                    let mut present = Vec::new();
                    for d in req.digests {
                        if self.cas.has_chunk(d).await? {
                            present.push(d);
                        }
                    }
                    let out = minicbor::to_vec(&CasHasChunksResp { present }).map_err(|e| {
                        FabricError::InvalidState(format!("encode CasHasChunksResp: {e}"))
                    })?;
                    Ok((PeerFrameOp::CasHasChunks, out))
                }
                .await,
            ),
            PeerFrameOp::CasPutChunkBatch => {
                let res = async {
                    let req: CasPutChunkBatchReq = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode CasPutChunkBatchReq: {e}"))
                    })?;
                    for entry in req.entries {
                        if *blake3::hash(&entry.data).as_bytes() != entry.digest.0 {
                            return Err(FabricError::Denied(
                                "batched CAS chunk BLAKE3 mismatch".into(),
                            ));
                        }
                        self.cas.put_chunk(&entry.data).await?;
                    }
                    self.cas.advance_fsync_epoch().await?;
                    Ok((PeerFrameOp::Ack, Vec::new()))
                }
                .await;
                Some(res)
            }
            PeerFrameOp::CasGetChunkBatch => Some(
                async {
                    let req: CasGetChunkBatchReq = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode CasGetChunkBatchReq: {e}"))
                    })?;
                    let mut entries = Vec::new();
                    for d in req.digests {
                        if let Ok(data) = self.chunk_here(d).await {
                            entries.push(CasChunkEntry { digest: d, data });
                        }
                    }
                    let out = minicbor::to_vec(&CasGetChunkBatchResp { entries }).map_err(|e| {
                        FabricError::InvalidState(format!("encode CasGetChunkBatchResp: {e}"))
                    })?;
                    Ok((PeerFrameOp::CasGetChunkBatch, out))
                }
                .await,
            ),
            PeerFrameOp::DurableDiskPutShard => Some(
                (|| {
                    let shard: DiskShardPayload = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode DiskShardPayload: {e}"))
                    })?;
                    self.disk_store.put_shard(&shard)?;
                    Ok((PeerFrameOp::Ack, Vec::new()))
                })(),
            ),
            PeerFrameOp::DurableDiskGetShard => Some(
                (|| {
                    let req: DiskShardGetReq = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode DiskShardGetReq: {e}"))
                    })?;
                    let shard = self.disk_store.get_shard(req.block_digest, req.shard_index)?;
                    let out = minicbor::to_vec(&shard).map_err(|e| {
                        FabricError::InvalidState(format!("encode DiskShardPayload: {e}"))
                    })?;
                    Ok((PeerFrameOp::DurableDiskGetShard, out))
                })(),
            ),
            PeerFrameOp::DurableDiskCommitRoot => Some(
                (|| {
                    let manifest: DiskRootManifest = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode DiskRootManifest: {e}"))
                    })?;
                    self.commit_root_of(sender_host_id, &manifest)?;
                    Ok((PeerFrameOp::Ack, Vec::new()))
                })(),
            ),
            PeerFrameOp::DurableDiskGetRoot => Some(
                (|| {
                    let vm_name: String = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode DurableDiskGetRoot: {e}"))
                    })?;
                    let opt = self.disk_store.get_root(&vm_name)?;
                    let out = minicbor::to_vec(&opt).map_err(|e| {
                        FabricError::InvalidState(format!("encode Option<DiskRootManifest>: {e}"))
                    })?;
                    Ok((PeerFrameOp::DurableDiskGetRoot, out))
                })(),
            ),
            PeerFrameOp::ClusterLeaseSync => {
                let res = async {
                    let incoming: ClusterLeaseSyncPayload =
                        minicbor::decode(payload).map_err(|e| {
                            FabricError::InvalidState(format!("decode ClusterLeaseSync: {e}"))
                        })?;
                    let reply = self
                        .merge_cluster_lease_sync(sender_host_id, incoming)
                        .await;
                    let out = minicbor::to_vec(&reply).map_err(|e| {
                        FabricError::InvalidState(format!("encode ClusterLeaseSync reply: {e}"))
                    })?;
                    Ok((PeerFrameOp::ClusterLeaseSync, out))
                }
                .await;
                Some(res)
            }
            PeerFrameOp::LeaseAsk => Some(
                async {
                    let ask = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode LeaseAsk: {e}")))?;
                    let vote = self.vote_on_lease(sender_host_id, &ask).await?;
                    let out = minicbor::to_vec(&vote)
                        .map_err(|e| FabricError::InvalidState(format!("encode LeaseVote: {e}")))?;
                    Ok((PeerFrameOp::LeaseAsk, out))
                }
                .await,
            ),
            PeerFrameOp::WorkspaceLatest => Some(
                async {
                    let id: String = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode WorkspaceLatest: {e}")))?;
                    let out = minicbor::to_vec(self.latest_workspace(&id).await)
                        .map_err(|e| FabricError::InvalidState(format!("encode PublishedWorkspace: {e}")))?;
                    Ok((PeerFrameOp::WorkspaceLatest, out))
                }
                .await,
            ),
            _ => None,
        }
    }

    /// Encode dirty 1 MiB blocks of local `disks/<vm_name>.ext4` into GF(256) `(k=2, m=2)` shards,
    /// distribute them across distinct cluster peers (+ local store), and quorum-commit the fenced
    /// `DiskRootManifest`.
    pub async fn sync_durable_disk_once(&self, vm_name: &str) -> FabricResult<(Digest32, u64, u64)> {
        let disk_path = self.config.state_dir.join("disks").join(format!("{vm_name}.ext4"));
        if !disk_path.is_file() {
            return Err(FabricError::NotFound(format!(
                "persistent disk missing for vm '{vm_name}'"
            )));
        }
        let guest = self.vms.lock().await.iter().find(|(_, vm)| vm.info.vm_name.as_deref() == Some(vm_name)).map(|(id, _)| id.clone());
        if let Some(id) = guest {
            // Another host may have taken it over, and its disk with it.
            self.sleep.refuse_fenced(&id)?;
        }
        let disk_path_clone = disk_path.clone();
        let (disk_size, mut hashes) = tokio::task::spawn_blocking(move || hash_file_blocks(&disk_path_clone))
            .await
            .map_err(|e| FabricError::Transport(format!("join disk hash: {e}")))??;

        let zero_full_digest = Digest32(*blake3::hash(&vec![0u8; DURABLE_BLOCK_SIZE]).as_bytes());
        let prev = self.disk_store.get_root(vm_name)?;
        if let Some(m) = prev.as_ref().filter(|m| m.disk_size == disk_size && m.block_digests == hashes) {
            return Ok((m.digest()?, 0, m.epoch));
        }
        let base_hashes: Vec<Digest32> = if prev.is_none() {
            if let Some(ref base_str) = self.host_caps.default_rootfs {
                let bp = std::path::PathBuf::from(base_str);
                if bp.is_file() {
                    tokio::task::spawn_blocking(move || hash_file_blocks(&bp).map(|(_, h)| h))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let (next_epoch, next_token) = prev.as_ref().map_or((1, 1), DiskRootManifest::next_version);
        let mut dirty_indices = Vec::new();
        for (idx, h) in hashes.iter().enumerate() {
            if *h == zero_full_digest {
                continue;
            }
            if prev.is_none() && base_hashes.get(idx) == Some(h) {
                continue;
            }
            let unchanged = prev
                .as_ref()
                .and_then(|m| m.block_digests.get(idx))
                .is_some_and(|old| old == h);
            if !unchanged {
                dirty_indices.push(idx);
            }
        }

        let peers = self.member_entries().await;
        let total_shards = usize::from(DEFAULT_PARITY_K) + usize::from(DEFAULT_PARITY_M);
        let mut blocks_synced = 0u64;

        for idx in dirty_indices {
            let offset = (idx as u64) * (DURABLE_BLOCK_SIZE as u64);
            let p_clone = disk_path.clone();
            let block = tokio::task::spawn_blocking(move || -> FabricResult<Vec<u8>> {
                let mut f = File::open(&p_clone)
                    .map_err(|e| FabricError::Transport(format!("open disk block: {e}")))?;
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| FabricError::Transport(format!("seek disk block: {e}")))?;
                let mut buf = vec![0u8; DURABLE_BLOCK_SIZE];
                let n = f
                    .read(&mut buf)
                    .map_err(|e| FabricError::Transport(format!("read disk block: {e}")))?;
                buf.truncate(n);
                Ok(buf)
            })
            .await
            .map_err(|e| FabricError::Transport(format!("join read block: {e}")))??;
            let digest = Digest32(*blake3::hash(&block).as_bytes());
            hashes[idx] = digest;
            if is_all_zero_block(&block) {
                continue;
            }

            let orig_len = u32::try_from(block.len()).unwrap_or(u32::MAX);
            let shards = rs_encode_block(&block, DEFAULT_PARITY_K, DEFAULT_PARITY_M)?;

            // Deterministic placement across local node + distinct healthy peers.
            let mut ring: Vec<(HostId, Option<PeerEntry>)> = vec![(self.identity.host_id, None)];
            for p in &peers {
                ring.push((p.meta.host_id, Some(p.clone())));
            }
            ring.sort_by_key(|(hid, _)| {
                let mut h = blake3::Hasher::new();
                h.update(&digest.0);
                h.update(&hid.0);
                *h.finalize().as_bytes()
            });

            let mut stored = BTreeSet::new();
            for (s_idx, s_data) in shards.into_iter().enumerate().take(total_shards) {
                let shard_payload = DiskShardPayload {
                    block_digest: digest,
                    shard_index: s_idx as u8,
                    orig_len,
                    parity_k: DEFAULT_PARITY_K,
                    parity_m: DEFAULT_PARITY_M,
                    data: s_data,
                };
                // Store locally for shard 0 AND distribute all shards across distinct ring nodes.
                if s_idx == 0 {
                    self.disk_store.put_shard(&shard_payload)?;
                    stored.insert(s_idx);
                }
                let (_, ref target_opt) = ring[s_idx % ring.len()];
                match target_opt {
                    None => {
                        self.disk_store.put_shard(&shard_payload)?;
                        stored.insert(s_idx);
                    }
                    Some(peer) => {
                        let enc = minicbor::to_vec(&shard_payload).map_err(|e| {
                            FabricError::InvalidState(format!("encode DiskShardPayload: {e}"))
                        })?;
                        let sent = self.call_peer_entry(peer, PeerFrameOp::DurableDiskPutShard, enc);
                        if sent.await.is_ok() {
                            stored.insert(s_idx);
                        }
                    }
                }
            }
            if stored.len() < usize::from(DEFAULT_PARITY_K) {
                return Err(FabricError::Transport(format!(
                    "block {idx} of disk '{vm_name}' cannot be read back: {} of its shards are stored, and it takes {DEFAULT_PARITY_K}",
                    stored.len()
                )));
            }
            blocks_synced = blocks_synced.saturating_add(1);
        }

        let manifest = DiskRootManifest {
            vm_name: vm_name.to_string(),
            disk_size,
            epoch: next_epoch,
            fencing_token: next_token,
            block_size: DURABLE_BLOCK_SIZE as u32,
            parity_k: DEFAULT_PARITY_K,
            parity_m: DEFAULT_PARITY_M,
            block_digests: hashes,
        };
        self.commit_disk_root(&manifest, &peers).await?;
        Ok((manifest.digest()?, blocks_synced, next_epoch))
    }

    /// Wait until the shadow of `vm_name` has what the VM has written to its disk up to now, since a root of the disk is there for others to read.
    ///
    /// # Errors
    ///
    /// `Transport` when that takes longer than a failover, and `Denied` when the shadow runs the VM.
    async fn pass_disk_output(&self, vm_name: &str) -> FabricResult<()> {
        let Some(vm_id_hex) = self.resolve_local_vm_id(vm_name).await else {
            return Ok(());
        };
        let hold = self.output_holds.of(&vm_id_hex);
        tokio::time::timeout(Duration::from_millis(SHADOW_RECOVERY_LIMIT_MS), hold.pass())
            .await
            .map_err(|_| FabricError::Transport(format!("the shadow of '{vm_name}' does not have the latest blocks of its disk")))?
    }

    /// Commit `manifest` on this host, and on each of `peers` that answers.
    async fn commit_disk_root(
        &self,
        manifest: &DiskRootManifest,
        peers: &[PeerEntry],
    ) -> FabricResult<()> {
        self.pass_disk_output(&manifest.vm_name).await?;
        self.check_has_lease(&manifest.vm_name).await?;
        self.commit_root_of(self.identity.host_id, manifest)?;
        let enc = minicbor::to_vec(manifest)
            .map_err(|e| FabricError::InvalidState(format!("encode DiskRootManifest: {e}")))?;
        for peer in peers {
            // The calls before this one may have outlasted the lease.
            self.check_has_lease(&manifest.vm_name).await?;
            let _ = self
                .call_peer_entry(peer, PeerFrameOp::DurableDiskCommitRoot, enc.clone())
                .await;
        }
        Ok(())
    }

    /// Put the disk that `earlier` describes back to that state. This is a new root of the disk, so no host takes the contents in between for newer ones.
    pub(crate) async fn restore_durable_disk(&self, earlier: &DiskRootManifest) -> FabricResult<()> {
        let now = self.disk_store.get_root(&earlier.vm_name)?;
        let (epoch, fencing_token) = now.as_ref().unwrap_or(earlier).next_version();
        let restored = DiskRootManifest {
            epoch,
            fencing_token,
            ..earlier.clone()
        };
        let peers = self.peer_entries().await;
        self.write_durable_disk(&restored, &peers).await?;
        self.commit_disk_root(&restored, &peers).await
    }

    /// Reconstruct local `disks/<vm_name>.ext4` from the highest-fencing-token `DiskRootManifest`
    /// and any `k` surviving `(k, m)` shards across local + surviving cluster peers.
    pub async fn reconstruct_durable_disk(&self, vm_name: &str) -> FabricResult<u64> {
        let mut best: Option<DiskRootManifest> = self.disk_store.get_root(vm_name)?;
        let peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        if let Ok(req_bytes) = minicbor::to_vec(vm_name) {
            for peer in &peers {
                if let Ok(resp) = self
                    .call_peer_entry(peer, PeerFrameOp::DurableDiskGetRoot, req_bytes.clone())
                    .await
                {
                    if let Ok(Some(cand)) =
                        minicbor::decode::<Option<DiskRootManifest>>(&resp.payload)
                    {
                        let better = best
                            .as_ref()
                            .is_none_or(|b| (cand.epoch, cand.fencing_token) > (b.epoch, b.fencing_token));
                        if better {
                            best = Some(cand);
                        }
                    }
                }
            }
        }
        match best {
            Some(manifest) => self.write_durable_disk(&manifest, &peers).await,
            None => Ok(0),
        }
    }

    /// Write the local `disks/<vm_name>.ext4` that `manifest` describes. Returns the number of blocks that were different.
    async fn write_durable_disk(
        &self,
        manifest: &DiskRootManifest,
        peers: &[PeerEntry],
    ) -> FabricResult<u64> {
        let vm_name = &manifest.vm_name;
        let disks_dir = self.config.state_dir.join("disks");
        fs::create_dir_all(&disks_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir disks: {e}")))?;
        let dst_path = disks_dir.join(format!("{vm_name}.ext4"));
        let applied_path = disks_dir.join(format!("{vm_name}.applied"));
        let target_hex = crate::daemon::hex_encode(&manifest.digest()?.0);
        if fs::read_to_string(&applied_path)
            .ok()
            .as_deref()
            .map(str::trim)
            == Some(target_hex.as_str())
            && dst_path.is_file()
            && dst_path
                .metadata()
                .is_ok_and(|md| md.len() == manifest.disk_size)
        {
            return Ok(0);
        }
        // Seed new failover target from identical local base rootfs image when present.
        if !dst_path.is_file() {
            if let Some(ref base_str) = self.host_caps.default_rootfs {
                let bp = std::path::Path::new(base_str);
                if bp.is_file() {
                    let _ = fs::copy(bp, &dst_path);
                }
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&dst_path)
            .map_err(|e| FabricError::Transport(format!("open dst disk: {e}")))?;
        file.set_len(manifest.disk_size)
            .map_err(|e| FabricError::Transport(format!("set_len dst disk: {e}")))?;

        let bsz = manifest.block_size as usize;
        let k = manifest.parity_k;
        let total = usize::from(k) + usize::from(manifest.parity_m);
        let mut repaired = 0u64;
        let mut read_buf = vec![0u8; bsz];
        let zero_block = vec![0u8; bsz];

        for (idx, expected) in manifest.block_digests.iter().enumerate() {
            let offset = (idx as u64) * (bsz as u64);
            let expected_len = (manifest.disk_size.saturating_sub(offset)).min(bsz as u64) as usize;
            let mut local_match = false;
            if file.seek(SeekFrom::Start(offset)).is_ok() {
                if let Ok(n) = file.read(&mut read_buf[..expected_len]) {
                    if n == expected_len && *blake3::hash(&read_buf[..n]).as_bytes() == expected.0 {
                        local_match = true;
                    }
                }
            }
            if local_match {
                continue;
            }
            // Fast path: all-zero block (full or short tail) requires zero shard fetches.
            if *blake3::hash(&zero_block[..expected_len]).as_bytes() == expected.0 {
                file.seek(SeekFrom::Start(offset))
                    .map_err(|e| FabricError::Transport(format!("seek zero block: {e}")))?;
                file.write_all(&zero_block[..expected_len])
                    .map_err(|e| FabricError::Transport(format!("write zero block: {e}")))?;
                repaired = repaired.saturating_add(1);
                continue;
            }

            let mut avail: Vec<(u8, Vec<u8>)> = Vec::new();
            let mut seen_idx = BTreeSet::new();
            for s_idx in 0..total {
                if avail.len() >= usize::from(k) {
                    break;
                }
                if let Ok(sh) = self.disk_store.get_shard(*expected, s_idx as u8) {
                    if seen_idx.insert(sh.shard_index) {
                        avail.push((sh.shard_index, sh.data));
                    }
                }
            }
            if avail.len() < usize::from(k) {
                for s_idx in 0..total {
                    if avail.len() >= usize::from(k) {
                        break;
                    }
                    if seen_idx.contains(&(s_idx as u8)) {
                        continue;
                    }
                    let req = DiskShardGetReq {
                        block_digest: *expected,
                        shard_index: s_idx as u8,
                    };
                    let Ok(req_bytes) = minicbor::to_vec(&req) else {
                        continue;
                    };
                    for peer in peers {
                        if let Ok(resp) = self
                            .call_peer_entry(peer, PeerFrameOp::DurableDiskGetShard, req_bytes.clone())
                            .await
                        {
                            if let Ok(sh) = minicbor::decode::<DiskShardPayload>(&resp.payload) {
                                if seen_idx.insert(sh.shard_index) {
                                    avail.push((sh.shard_index, sh.data));
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if avail.len() < usize::from(k) {
                return Err(FabricError::NotFound(format!(
                    "durable disk '{vm_name}' block {idx} missing shards (have {}, need {k})",
                    avail.len()
                )));
            }
            let recovered = rs_decode_block(&avail, k, expected_len)?;
            if *blake3::hash(&recovered).as_bytes() != expected.0 {
                return Err(FabricError::Denied(format!(
                    "durable disk '{vm_name}' block {idx} failed BLAKE3 verification"
                )));
            }
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| FabricError::Transport(format!("seek write block: {e}")))?;
            file.write_all(&recovered)
                .map_err(|e| FabricError::Transport(format!("write recovered block: {e}")))?;
            repaired = repaired.saturating_add(1);
        }
        file.sync_all()
            .map_err(|e| FabricError::Transport(format!("fsync {}: {e}", dst_path.display())))?;
        let _ = fs::write(&applied_path, format!("{target_hex}\n"));
        let _ = self.disk_store.commit_root(manifest);
        Ok(repaired)
    }

    /// Take the addresses that `sender` says it has or passes on. It gets that of a microVM with a lease only once a majority of the authorities says that it has the lease.
    pub(crate) async fn merge_vips(&self, sender: HostId, records: Vec<VipMovedRecord>) {
        let mut others = Vec::with_capacity(records.len());
        for record in records {
            let has_lease = self.vm_leases.decided(&vm_key(&record.vm_name)).is_some();
            if !has_lease || !self.vips.would_admit(sender, &record).await {
                others.push(record);
                continue;
            }
            self.vips.hear(record.clone()).await;
            // Apart from this, because an authority that does not answer would hold up the gossip.
            let daemon = self.clone();
            tokio::spawn(async move {
                if daemon.is_home_of(&record.vm_name, sender).await {
                    daemon.vips.merge(sender, vec![record]).await;
                }
            });
        }
        self.vips.merge(sender, others).await;
    }

    /// Whether another host claims the address of `vm_name` with a later epoch although this host has the lease. This host then has to claim it with a later one still, since hosts send requests to the latest.
    async fn is_outbid(&self, vm_name: &str) -> bool {
        self.vm_leases.has(vm_name) && self.vips.owner(vm_name).await.is_some_and(|owner| owner.owner_host_id != self.identity.host_id)
    }

    pub(crate) async fn merge_cluster_lease_sync(
        &self,
        sender_host_id: HostId,
        incoming: ClusterLeaseSyncPayload,
    ) -> ClusterLeaseSyncPayload {
        // No error, because a host that got one would take this one for lost.
        if self.authorized_peers.is_foreign(&sender_host_id) {
            return ClusterLeaseSyncPayload::default();
        }
        // A host of this fabric may not have heard yet that another one is not of it.
        let ClusterLeaseSyncPayload { mut leases, mut vips, decided, groups, endpoints } = incoming;
        leases.retain(|lease| !self.authorized_peers.is_foreign(&lease.owner_host_id));
        vips.retain(|record| !self.authorized_peers.is_foreign(&record.owner_host_id));
        let now_ms = BootTime::now().as_millis();
        self.vm_leases.learn(decided).await;
        self.merge_vips(sender_host_id, vips).await;
        if let Err(e) = self.groups.take(groups) {
            eprintln!("fabricd: cannot store the workload groups that a peer has: {e}");
        }
        if let Some(endpoints) = endpoints {
            self.groups.hear(sender_host_id, endpoints);
        }
        {
            let mut held = self.cluster_leases.lock().await;
            for cand in leases {
                match held.get(&cand.vm_name) {
                    None => {
                        held.insert(cand.vm_name.clone(), (cand, now_ms));
                    }
                    Some((existing, _)) => {
                        let incoming_key = (cand.epoch, cand.fencing_token);
                        let existing_key = (existing.epoch, existing.fencing_token);
                        if incoming_key > existing_key
                            || (incoming_key == existing_key
                                && cand.owner_host_id == existing.owner_host_id
                                && sender_host_id == cand.owner_host_id)
                        {
                            held.insert(cand.vm_name.clone(), (cand, now_ms));
                        }
                    }
                }
            }
        }
        let out_leases: Vec<ClusterVmLease> = self
            .cluster_leases
            .lock()
            .await
            .values()
            .map(|(l, _)| l.clone())
            .collect();
        ClusterLeaseSyncPayload {
            leases: out_leases,
            vips: self.vips.records().await,
            decided: self.vm_leases.all_decided(),
            groups: self.groups.records(),
            endpoints: Some(self.own_endpoints().await),
        }
    }

    pub(crate) async fn refresh_local_persistent_leases(&self) {
        let now_ms = BootTime::now().as_millis();
        let mut all_nodes: Vec<(HostId, String, String)> = vec![(
            self.identity.host_id,
            self.identity.node_name.clone(),
            std::env::consts::ARCH.to_string(),
        )];
        // A host that takes no guest could not start the microVM.
        for p in self.member_entries().await.iter().filter(|p| !self.is_closed(&p.meta)) {
            all_nodes.push((p.meta.host_id, p.meta.node_name.clone(), p.meta.arch.clone()));
        }

        struct LocalPersistentVm {
            vm_id_hex: String,
            vm_name: String,
            persistent: bool,
            unmodified: bool,
            enable_gpu: bool,
            vcpus: u32,
            memory_bytes: u64,
            workspace_id: Option<String>,
        }
        let locals: Vec<LocalPersistentVm> = self
            .vms
            .lock()
            .await
            .iter()
            .filter(|(_, v)| v.info.persistent == Some(true) && v.info.vm_name.is_some())
            .filter(|(id, _)| !self.sleep.is_fenced(id))
            .map(|(id, v)| LocalPersistentVm {
                vm_id_hex: id.clone(),
                vm_name: v.info.vm_name.clone().unwrap_or_default(),
                persistent: v.info.persistent.unwrap_or(false),
                unmodified: v.info.unmodified.unwrap_or(false),
                enable_gpu: v.info.enable_gpu.unwrap_or(false),
                vcpus: v.info.vcpus,
                memory_bytes: v.info.memory_bytes,
                workspace_id: v.info.workspace_id.clone(),
            })
            .collect();

        for LocalPersistentVm {
            vm_id_hex,
            vm_name,
            persistent,
            unmodified,
            enable_gpu,
            vcpus,
            memory_bytes: mem,
            workspace_id: ws_id,
        } in locals
        {
            let (vip, _) = derive_vm_vip(self.identity.fabric_id, &vm_name);
            let vip_str = vip.to_string();
            let ws_bytes = self
                .pack_local_workspace(&vm_id_hex)
                .await
                .ok()
                .and_then(|m| minicbor::to_vec(&m).ok())
                .unwrap_or_default();
            let disk_root = self
                .disk_store
                .get_root(&vm_name)
                .ok()
                .flatten()
                .and_then(|m| m.digest().ok());

            {
                let mut leases = self.cluster_leases.lock().await;
                // A stop takes the VM out of the table before it revokes the lease, which has to stay revoked.
                if !self.vms.lock().await.contains_key(&vm_id_hex) {
                    continue;
                }
                // The others would hear of an owner that they may already have replaced.
                if self.vm_leases.is_lost(&vm_name) {
                    continue;
                }
                let prev = leases.get(&vm_name).map(|(l, _)| l.clone());
                // A VM that wakes is there before its guest answers.
                let phase = prev.as_ref().and_then(|lease| lease.phase);
                let kept_phase = phase.filter(|_| self.sessions.is_moving(&vm_name));
                if phase.is_some() && kept_phase.is_none() {
                    if let Err(e) = self.sessions.forget(&vm_name) {
                        eprintln!("fabricd: session '{vm_name}' runs and is still on record as dormant: {e}");
                    }
                }
                let (ep, tok) = match prev {
                    Some(p) if p.owner_host_id == self.identity.host_id && !self.is_outbid(&vm_name).await => {
                        self.vips.keep(&vm_name, &self.identity.node_name, p.epoch).await;
                        (p.epoch, p.fencing_token.saturating_add(1))
                    }
                    other => {
                        let known = other.map_or(0, |p| p.epoch);
                        let vip = self
                            .vips
                            .take_over(&vm_name, &self.identity.node_name, known)
                            .await;
                        (vip.epoch, 1)
                    }
                };
                let shadow = elect_standby_shadow(
                    &vip_str,
                    ep,
                    self.identity.host_id,
                    &all_nodes,
                    std::env::consts::ARCH,
                );
                let standby = all_nodes.iter().find(|(_, name, _)| Some(name) == shadow.as_ref()).map(|(host, ..)| *host);
                self.vm_leases.set_standby(&vm_name, standby);
                let lease = ClusterVmLease {
                    vm_name: vm_name.clone(),
                    wg_vip: vip_str.clone(),
                    owner_host_id: self.identity.host_id,
                    owner_node: self.identity.node_name.clone(),
                    owner_arch: std::env::consts::ARCH.to_string(),
                    epoch: ep,
                    fencing_token: tok,
                    lease_ttl_ms: DEFAULT_VM_LEASE_TTL_MS,
                    standby_shadow_node: shadow.clone(),
                    latest_disk_root: disk_root,
                    workspace_id: ws_id.clone(),
                    persistent,
                    unmodified,
                    enable_gpu,
                    vcpus,
                    memory_bytes: mem,
                    active_vm_id_hex: Some(vm_id_hex.clone()),
                    workspace_manifest_cbor: ws_bytes,
                    phase: kept_phase,
                };
                leases.insert(vm_name.clone(), (lease, now_ms));
            }
            self.ssh_proxy
                .register_vm_endpoint(&vm_name, vip, self.identity.host_id);
        }
    }

    /// Revoke the lease that this host has on a VM, here and on every peer that answers. The others learn it by gossip.
    pub(crate) async fn revoke_cluster_lease(&self, vm_name: &str) {
        let revoked = {
            let mut leases = self.cluster_leases.lock().await;
            let Some((lease, last_seen_ms)) = leases.get_mut(vm_name) else {
                return;
            };
            if lease.owner_host_id != self.identity.host_id || lease.is_revoked() {
                return;
            }
            *lease = lease.clone().revoked();
            *last_seen_ms = BootTime::now().as_millis();
            lease.clone()
        };
        self.tell_peers_of(revoked).await;
    }

    /// Send `lease` to every peer, and return when each has it or did not answer.
    pub(crate) async fn tell_peers_of(&self, lease: ClusterVmLease) {
        let vm_name = lease.vm_name.clone();
        let payload = ClusterLeaseSyncPayload { leases: vec![lease], ..ClusterLeaseSyncPayload::default() };
        let bytes = match minicbor::to_vec(&payload) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("fabricd: encode the lease of '{vm_name}': {e}");
                return;
            }
        };
        let peers = self.member_entries().await;
        for peer in peers {
            let sent = self.call_peer_entry(&peer, PeerFrameOp::ClusterLeaseSync, bytes.clone());
            if let Err(e) = sent.await {
                eprintln!(
                    "fabricd: {} learns by gossip that the lease of '{vm_name}' has changed: {e}",
                    peer.meta.node_name
                );
            }
        }
    }

    pub(crate) async fn gossip_and_check_failover_once(&self) {
        #[cfg(test)]
        let _round = self.gossip.lock().await;
        self.refresh_local_persistent_leases().await;
        let endpoints = Some(self.own_endpoints().await);
        let payload_obj = ClusterLeaseSyncPayload {
            leases: self
                .cluster_leases
                .lock()
                .await
                .values()
                .map(|(l, _)| l.clone())
                .collect(),
            vips: self.vips.records().await,
            decided: self.vm_leases.all_decided(),
            groups: self.groups.records(),
            endpoints,
        };
        let Ok(enc) = minicbor::to_vec(&payload_obj) else {
            return;
        };
        let peers = self.member_entries().await;
        let mut live_peer_ids = BTreeSet::new();
        let mut live_peers: Vec<(HostId, String, String)> = Vec::new();
        for peer in &peers {
            if let Ok(resp) = self
                .call_peer_entry(peer, PeerFrameOp::ClusterLeaseSync, enc.clone())
                .await
            {
                live_peer_ids.insert(peer.meta.host_id);
                if !self.is_closed(&peer.meta) {
                    live_peers.push((
                        peer.meta.host_id,
                        peer.meta.node_name.clone(),
                        peer.meta.arch.clone(),
                    ));
                }
                if let Ok(reply) = minicbor::decode::<ClusterLeaseSyncPayload>(&resp.payload) {
                    let _ = self
                        .merge_cluster_lease_sync(peer.meta.host_id, reply)
                        .await;
                }
            }
        }

        self.sleep.heard_from(live_peer_ids.clone());

        // Proactively keep standby_shadow local disk warm (P3).
        let now_ms = BootTime::now().as_millis();
        let snapshot: Vec<(ClusterVmLease, u64)> = self
            .cluster_leases
            .lock()
            .await
            .values()
            .cloned()
            .collect();
        for (lease, last_seen_ms) in snapshot {
            if lease.owner_host_id == self.identity.host_id {
                continue;
            }
            if lease.standby_shadow_node.as_deref() == Some(self.identity.node_name.as_str())
                && live_peer_ids.contains(&lease.owner_host_id)
            {
                let _ = self.reconstruct_durable_disk(&lease.vm_name).await;
            }
            if live_peer_ids.contains(&lease.owner_host_id) {
                continue;
            }
            let elapsed = now_ms.saturating_sub(last_seen_ms);
            // The others leave this host out, and one of them takes the microVM.
            if self.takes_no_guests() {
                continue;
            }
            if should_take_over_expired_lease(
                &lease,
                self.identity.host_id,
                &self.identity.node_name,
                std::env::consts::ARCH,
                &live_peers,
                elapsed,
            ) {
                // Two hosts cannot tell a split from a crash, so neither takes over from the other.
                if self.vm_leases.decided(&vm_key(&lease.vm_name)).is_some_and(|decided| decided.authorities.current.len() < AUTHORITIES) {
                    continue;
                }
                if lease.phase.is_some() {
                    if let Err(e) = self.adopt_dormant(&lease, &live_peers).await {
                        eprintln!("fabricd: take the lease of the dormant session '{}': {e}", lease.vm_name);
                    }
                    continue;
                }
                eprintln!(
                    "fabricd: T_max expired ({elapsed}ms >= {}ms) for '{}' on {}; initiating automatic failover",
                    lease.lease_ttl_ms, lease.vm_name, lease.owner_node
                );
                if let Err(e) = self.execute_automatic_failover(&lease).await {
                    eprintln!(
                        "fabricd: automatic failover for '{}' failed: {e}",
                        lease.vm_name
                    );
                }
            }
        }
    }

    /// Fails with `Denied` if this host has heard that another one has a later lease than `expired`.
    pub(crate) async fn refuse_renewed(&self, expired: &ClusterVmLease) -> FabricResult<()> {
        let leases = self.cluster_leases.lock().await;
        match leases.get(&expired.vm_name) {
            Some((lease, _)) if lease.owner_host_id != self.identity.host_id && lease.replaces(expired) => {
                Err(FabricError::Denied(format!("{} has renewed the lease of '{}'", lease.owner_node, lease.vm_name)))
            }
            _ => Ok(()),
        }
    }

    async fn execute_automatic_failover(&self, expired: &ClusterVmLease) -> FabricResult<()> {
        let already_local = self
            .vms
            .lock()
            .await
            .values()
            .any(|v| v.info.vm_name.as_deref() == Some(expired.vm_name.as_str()));
        if already_local {
            return Ok(());
        }
        self.refuse_renewed(expired).await?;
        let started = self.sessions.starter.start_session(self, expired, None).await?;

        // The owner may have woken while this host read the disk and booted.
        if let Err(renewed) = self.refuse_renewed(expired).await {
            self.stop_local_vm_internal_mode(&started, false, false).await?;
            self.remove_persistent_vm_record(&expired.vm_name);
            return Err(renewed);
        }

        let now_ms = BootTime::now().as_millis();
        let vip = self
            .vips
            .take_over(&expired.vm_name, &self.identity.node_name, expired.epoch)
            .await;
        let new_lease = ClusterVmLease {
            owner_host_id: self.identity.host_id,
            owner_node: self.identity.node_name.clone(),
            owner_arch: std::env::consts::ARCH.to_string(),
            epoch: vip.epoch,
            fencing_token: 1,
            lease_ttl_ms: DEFAULT_VM_LEASE_TTL_MS,
            active_vm_id_hex: Some(started),
            ..expired.clone()
        };
        self.cluster_leases
            .lock()
            .await
            .insert(expired.vm_name.clone(), (new_lease.clone(), now_ms));
        // The connections that wait on the other hosts go on once those hear of it.
        let taken_over = ClusterLeaseSyncPayload { leases: vec![new_lease], vips: vec![vip], decided: self.vm_leases.all_decided(), ..ClusterLeaseSyncPayload::default() };
        self.announce(&taken_over).await;
        Ok(())
    }

    /// Start the microVM of `lease` here from its replicated disk and workspace, with the kernel of this host.
    pub(crate) async fn boot_from_lease(&self, lease: &ClusterVmLease) -> FabricResult<DaemonVmInfo> {
        // The owner may run on the other side of a split, so silence alone is no reason to touch the disk.
        let _lease = self.take_vm_lease(&lease.vm_name).await?;
        let repaired = self.reconstruct_durable_disk(&lease.vm_name).await?;
        eprintln!(
            "fabricd: reconstructed {repaired} durable block(s) for failover vm '{}'",
            lease.vm_name
        );
        let kernel = self.host_caps.default_kernel.clone().ok_or_else(|| {
            FabricError::NotFound("no default kernel for failover boot".into())
        })?;
        let initrd = if lease.unmodified {
            None
        } else {
            self.host_caps.default_initrd.clone()
        };
        let info = self
            .vm_boot_interactive(
                kernel,
                initrd,
                crate::dormant::LEASE_CMDLINE.to_string(),
                lease.vcpus,
                lease.memory_bytes,
                None,
                None,
                lease.workspace_id.clone(),
                false,
                Some(lease.vm_name.clone()),
                Some("auto".to_string()),
                true,
                lease.unmodified,
                lease.enable_gpu,
                None,
            )
            .await?;

        if !lease.workspace_manifest_cbor.is_empty() {
            if let Ok(manifest) = minicbor::decode::<crate::workspace::WorkspaceBundleManifest>(
                &lease.workspace_manifest_cbor,
            ) {
                let _ = self
                    .hydrate_local_workspace(&info.vm_id_hex, &manifest)
                    .await;
            }
        }
        Ok(info)
    }

    pub(crate) async fn startup_remote_lease_blocks_boot(&self, vm_name: &str) -> bool {
        let local_epoch = self
            .cluster_leases
            .lock()
            .await
            .get(vm_name)
            .map_or(0, |(l, _)| l.epoch);
        let leases = self.cluster_leases.lock().await;
        if let Some((remote, _)) = leases.get(vm_name) {
            return remote_lease_blocks_local_boot(self.identity.host_id, local_epoch, remote);
        }
        false
    }

    /// Resolve a local VM's guest TCP endpoint (`<guest_ip>:<port>` for Level 0 black-box guests).
    pub(crate) async fn resolve_local_guest_ip(&self, vm_id_hex: &str) -> Option<String> {
        let vm_id = self.vms.lock().await.get(vm_id_hex).map(|v| v.vm_id)?;
        let mac = derive_vm_mac(&vm_id);
        #[cfg(target_os = "linux")]
        {
            self.dhcp_leases
                .lock()
                .ok()
                .and_then(|tbl| tbl.lookup(mac))
                .map(|ip| ip.to_string())
        }
        #[cfg(target_os = "macos")]
        {
            let mac_str = format_mac(mac);
            let raw = fs::read_to_string("/var/db/dhcpd_leases").ok()?;
            parse_macos_dhcpd_lease_ip(&raw, &mac_str).map(|ip| ip.to_string())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = mac;
            None
        }
    }

    /// Connect a TCP stream to a local VM's `port` (trying direct `eth0` `<guest_ip>:<port>`
    /// first for Level 0 black-box unmodified guests, falling back to `AF_VSOCK` `TcpDial`).
    #[cfg(unix)]
    async fn open_local_vm_tcp(&self, vm_name_or_id: &str, port: u16) -> FabricResult<TcpStreamOrUnix> {
        let resolved_id = self
            .resolve_local_vm_id(vm_name_or_id)
            .await
            .ok_or_else(|| FabricError::NotFound(format!("vm '{vm_name_or_id}' not found")))?;
        if let Some(guest_ip) = self.resolve_local_guest_ip(&resolved_id).await {
            let addr = format!("{guest_ip}:{port}");
            if let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&addr)).await
            {
                let _ = stream.set_nodelay(true);
                return Ok(TcpStreamOrUnix::Tcp(stream));
            }
        }
        let sock = self
            .vms
            .lock()
            .await
            .get(&resolved_id)
            .and_then(|v| v.vsock_socket.clone())
            .ok_or_else(|| {
                FabricError::NotFound(format!(
                    "vm '{vm_name_or_id}' has neither reachable guest IP nor AF_VSOCK socket"
                ))
            })?;
        let mut guest = self.connect_guest(&resolved_id, &sock).await?;
        let dial_bytes = minicbor::to_vec(&GuestAgentReq::TcpDial {
            addr: format!("127.0.0.1:{port}"),
        })
        .map_err(|e| FabricError::InvalidState(format!("encode TcpDial: {e}")))?;
        write_framed_bytes(&mut guest, &dial_bytes).await?;
        let resp_raw = read_framed_bytes(&mut guest).await?;
        let resp: GuestAgentResp = minicbor::decode(&resp_raw)
            .map_err(|e| FabricError::InvalidState(format!("decode TcpDial resp: {e}")))?;
        if !matches!(resp, GuestAgentResp::StreamReady) {
            return Err(FabricError::Transport(format!(
                "guest TcpDial rejected port {port}: {resp:?}"
            )));
        }
        Ok(TcpStreamOrUnix::Unix(guest))
    }

    #[cfg(unix)]
    pub(crate) async fn serve_remote_vm_tcp_proxy_upgrade(
        &self,
        mut peer_stream: PeerStream,
        env: PeerFrameEnvelope,
    ) -> FabricResult<()> {
        if let Err(e) = self.authorize_inbound_peer_frame(&env).await {
            let err = sign_peer_frame(
                &self.identity,
                env.request_id,
                PeerFrameOp::Error,
                e.to_string().into_bytes(),
            );
            if let Ok(b) = minicbor::to_vec(&err) {
                let _ = write_framed_bytes(&mut peer_stream, &b).await;
            }
            return Ok(());
        }
        let req: VmTcpProxyReq = match minicbor::decode(&env.payload) {
            Ok(r) => r,
            Err(e) => {
                let err = sign_peer_frame(
                    &self.identity,
                    env.request_id,
                    PeerFrameOp::Error,
                    format!("decode VmTcpProxyReq: {e}").into_bytes(),
                );
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut peer_stream, &b).await;
                }
                return Ok(());
            }
        };
        if let Err(e) = self.check_tenant(env.sender_host_id, &req.vm_name_or_id).await {
            return self.refuse_upgrade(&mut peer_stream, env.request_id, &e).await;
        }
        // Held until the connection ends.
        let entered = self.enter_session(&req.vm_name_or_id, req.port).await;
        let target = if let Err(e) = &entered {
            Err(FabricError::InvalidState(e.to_string()))
        } else if req.resume_key.is_some() {
            self.open_local_vm_tcp_resumable(&req.vm_name_or_id, req.port, &req)
                .await
        } else {
            self.open_local_vm_tcp(&req.vm_name_or_id, req.port).await
        };
        let target = match target {
            Ok(t) => t,
            Err(e) => {
                let err = sign_peer_frame(
                    &self.identity,
                    env.request_id,
                    PeerFrameOp::Error,
                    e.to_string().into_bytes(),
                );
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut peer_stream, &b).await;
                }
                return Ok(());
            }
        };
        let ack = sign_peer_frame(&self.identity, env.request_id, PeerFrameOp::Ack, Vec::new());
        let ack_bytes = minicbor::to_vec(&ack)
            .map_err(|e| FabricError::InvalidState(format!("encode Ack: {e}")))?;
        write_framed_bytes(&mut peer_stream, &ack_bytes).await?;
        bridge_peer_and_target(peer_stream, target).await;
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) async fn serve_control_vm_tcp_proxy_upgrade(
        &self,
        mut cli: UnixStream,
        vm_name_or_id: &str,
        port: u16,
    ) -> FabricResult<()> {
        let ok_b = minicbor::to_vec(&crate::daemon::DaemonControlResp::StreamReady)
            .map_err(|e| FabricError::InvalidState(format!("encode StreamReady: {e}")))?;
        write_framed_bytes(&mut cli, &ok_b).await?;
        self.bridge_resumable_client(cli, vm_name_or_id, port, new_stream_id())
            .await;
        Ok(())
    }

    /// Connect to `port` of a microVM without the means to resume the stream.
    #[cfg(unix)]
    pub(crate) async fn open_proxy_backend(
        &self,
        vm_name_or_id: &str,
        port: u16,
        stream_id: [u8; 16],
    ) -> FabricResult<TcpStreamOrUnix> {
        let mut last_err = FabricError::NotFound(format!("vm '{vm_name_or_id}' unreachable"));
        if let Ok(t) = self.open_local_vm_tcp(vm_name_or_id, port).await {
            return Ok(t);
        }
        // Resolve current owner via VIP-Moved / fleet list and dial over multi-path.
        let target_peer = {
            let vip_owner = self
                .vips
                .owner(vm_name_or_id)
                .await
                .map(|v| v.owner_host_id);
            if let Some(hid) = vip_owner {
                self.peers.lock().await.get(&hid).cloned()
            } else {
                None
            }
        };
        let peers_to_try = if let Some(p) = target_peer {
            vec![p]
        } else {
            self.peers.lock().await.values().cloned().collect()
        };
        let req = VmTcpProxyReq {
            vm_name_or_id: vm_name_or_id.to_string(),
            port,
            stream_id,
            resume_key: None,
            resume: None,
            ack_seq: None,
            resume_mac: None,
        };
        let req_bytes = minicbor::to_vec(&req)
            .map_err(|e| FabricError::InvalidState(format!("encode VmTcpProxyReq: {e}")))?;
        for peer in peers_to_try {
            for addr in self.paths.candidates(&peer) {
                let connecting = self.links.dial(&addr, peer.meta.host_id, None, &[]);
                let Ok(Ok(mut s)) = tokio::time::timeout(Duration::from_secs(3), connecting).await else {
                    self.paths.record_failure(peer.meta.host_id, &addr);
                    continue;
                };
                let req_id = self.req_seq.fetch_add(1, Ordering::Relaxed);
                let env = sign_peer_frame(
                    &self.identity,
                    req_id,
                    PeerFrameOp::VmTcpProxy,
                    req_bytes.clone(),
                );
                let Ok(raw) = minicbor::to_vec(&env) else {
                    continue;
                };
                if write_framed_bytes(&mut s, &raw).await.is_err() {
                    continue;
                }
                let Ok(reply_raw) = read_framed_bytes(&mut s).await else {
                    continue;
                };
                let Ok(reply) = minicbor::decode::<PeerFrameEnvelope>(&reply_raw) else {
                    continue;
                };
                if self
                    .authorize_peer_reply(&reply, Some(peer.meta.host_id))
                    .await
                    .is_ok()
                    && reply.op == PeerFrameOp::Ack
                {
                    return Ok(TcpStreamOrUnix::Peer(Box::new(s)));
                }
                if reply.op == PeerFrameOp::Error {
                    last_err = FabricError::Transport(
                        String::from_utf8_lossy(&reply.payload).into_owned(),
                    );
                }
            }
        }
        Err(last_err)
    }

    /// Spawn the local Layer 6 SSH proxy TCP listener forwarding incoming SSH to `default`.
    #[cfg(unix)]
    pub(crate) async fn spawn_ssh_proxy_listener(&self, bind_addr: SocketAddr) -> FabricResult<SocketAddr> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| FabricError::Transport(format!("bind ssh proxy {bind_addr}: {e}")))?;
        let local = listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("ssh proxy local_addr: {e}")))?;
        let daemon = self.clone();
        let default_vm = std::env::var("FABRIC_SSH_PROXY_VM").unwrap_or_else(|_| "default".into());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = daemon.shutdown_notify.notified() => break,
                    res = listener.accept() => {
                        let Ok((client, _)) = res else { break; };
                        let _ = client.set_nodelay(true);
                        let d = daemon.clone();
                        let vm = default_vm.clone();
                        tokio::spawn(async move {
                            d.bridge_resumable_client(client, &vm, 22, new_stream_id()).await;
                        });
                    }
                }
            }
        });
        Ok(local)
    }

    /// Send `payload` to the host at `addr` alone, and return its answer. It has to be `expected_peer`, or any enrolled one without that, and another is sent nothing. Only a connection to an `expected_peer` has the marks of `class`.
    pub(crate) async fn call_peer_addr_raw(
        &self,
        addr: &str,
        op: PeerFrameOp,
        class: Option<QosClass>,
        payload: Vec<u8>,
        expected_peer: Option<HostId>,
    ) -> FabricResult<PeerFrameEnvelope> {
        #[cfg(test)]
        if expected_peer.is_some_and(|peer| self.cut_off.lock().unwrap().contains(&peer)) {
            return Err(FabricError::Transport(format!("connect peer {addr}: the network is split")));
        }
        let connecting = async {
            match expected_peer {
                Some(peer) => self.links.dial(addr, peer, class, &[]).await,
                None => self.links.dial_anyone(addr).await,
            }
        };
        let mut stream = tokio::time::timeout(Duration::from_millis(1500), connecting).await.map_err(|_| {
            FabricError::Transport(format!("connect peer {addr}: timed out after 1500ms"))
        })??;
        if expected_peer.is_none() && !self.authorized_peers.is_at(&stream) {
            return Err(FabricError::Denied(format!("the host at {addr} is not an enrolled cluster member")));
        }
        #[cfg(test)]
        self.sent_as.lock().unwrap().push((op, class));
        let req_id = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let env = sign_peer_frame(&self.identity, req_id, op, payload);
        let raw = minicbor::to_vec(&env)
            .map_err(|e| FabricError::InvalidState(format!("encode peer env: {e}")))?;
        write_framed_bytes(&mut stream, &raw).await?;

        let reply_raw = read_framed_bytes(&mut stream).await?;
        let reply: PeerFrameEnvelope = minicbor::decode(&reply_raw)
            .map_err(|e| FabricError::InvalidState(format!("decode peer reply: {e}")))?;
        self.authorize_peer_reply(&reply, expected_peer).await?;
        check_sender(&stream, reply.sender_host_id)?;
        if reply.op == PeerFrameOp::Error {
            return Err(FabricError::Denied(
                String::from_utf8_lossy(&reply.payload).into_owned(),
            ));
        }
        Ok(reply)
    }
}

#[cfg(unix)]
pub(crate) enum TcpStreamOrUnix {
    Tcp(TcpStream),
    /// By way of the host that has the guest.
    Peer(Box<PeerStream>),
    Unix(HeldStream),
}

#[cfg(unix)]
impl TcpStreamOrUnix {
    pub(crate) fn split(self) -> (GuestReader, GuestWriter) {
        match self {
            Self::Tcp(stream) => {
                let (reader, writer) = stream.into_split();
                (Box::new(reader), Box::new(writer))
            }
            Self::Peer(stream) => {
                let (reader, writer) = tokio::io::split(*stream);
                (Box::new(reader), Box::new(writer))
            }
            Self::Unix(stream) => {
                let (reader, writer) = stream.into_split();
                (Box::new(reader), Box::new(writer))
            }
        }
    }
}

#[cfg(unix)]
pub(crate) async fn bridge_peer_and_target(peer: PeerStream, target: TcpStreamOrUnix) {
    let (mut from_peer, mut to_peer) = tokio::io::split(peer);
    let (mut from_target, mut to_target) = target.split();
    let t1 = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut from_peer, &mut to_target).await;
        let _ = to_target.shutdown().await;
    });
    let _ = tokio::io::copy(&mut from_target, &mut to_peer).await;
    let _ = to_peer.shutdown().await;
    let _ = t1.await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::DaemonConfig;
    use crate::failover::DEFAULT_VM_LEASE_TTL_MS;

    #[tokio::test]
    async fn third_party_gossip_does_not_refresh_owner_last_seen_ms() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FabricDaemon::start(DaemonConfig {
            state_dir: dir.path().to_path_buf(),
            node_name: "observer".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: dir.path().join("obs.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();

        let owner = HostId([1; 32]);
        let third_party = HostId([9; 32]);
        let lease = ClusterVmLease {
            vm_name: "default".into(),
            wg_vip: "fd00::1".into(),
            owner_host_id: owner,
            owner_node: "owner-node".into(),
            owner_arch: "aarch64".into(),
            epoch: 2,
            fencing_token: 5,
            lease_ttl_ms: DEFAULT_VM_LEASE_TTL_MS,
            standby_shadow_node: Some("observer".into()),
            latest_disk_root: None,
            workspace_id: None,
            persistent: true,
            unmodified: false,
            enable_gpu: false,
            vcpus: 2,
            memory_bytes: 1_073_741_824,
            active_vm_id_hex: None,
            workspace_manifest_cbor: Vec::new(),
            phase: None,
        };
        let payload = ClusterLeaseSyncPayload {
            leases: vec![lease.clone()],
            ..ClusterLeaseSyncPayload::default()
        };
        let _ = daemon.merge_cluster_lease_sync(owner, payload.clone()).await;
        let ts_initial = daemon
            .cluster_leases
            .lock()
            .await
            .get("default")
            .unwrap()
            .1;
        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = daemon
            .merge_cluster_lease_sync(third_party, payload.clone())
            .await;
        let ts_after_third = daemon
            .cluster_leases
            .lock()
            .await
            .get("default")
            .unwrap()
            .1;
        assert_eq!(ts_after_third, ts_initial);

        let _ = daemon.merge_cluster_lease_sync(owner, payload).await;
        let ts_after_owner = daemon
            .cluster_leases
            .lock()
            .await
            .get("default")
            .unwrap()
            .1;
        assert!(ts_after_owner > ts_initial);
        daemon.shutdown();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_vm_that_is_stopped_for_good_is_not_taken_over() {
        let dir = tempfile::tempdir().unwrap();
        let [owner, standby] = &crate::daemon::tests::enrolled_pair(dir.path()).await;
        let stop = async |forget: bool| {
            let sock = dir.path().join("no-agent.sock");
            let id = crate::daemon::tests::track_fake_vm(owner, [7; 16], Some("db"), sock).await;
            owner.vms.lock().await.get_mut(&id).unwrap().info.persistent = Some(true);
            owner.gossip_and_check_failover_once().await;
            // No driver knows the VM, so the stop reports an error after it did the rest.
            drop(owner.stop_local_vm_internal(&id, forget).await);
        };
        let lease = async |daemon: &FabricDaemon| daemon.cluster_leases.lock().await["db"].0.clone();
        let owner_id = owner.identity.host_id;

        // A restart of the daemon stops its VMs too, and they come back.
        stop(false).await;
        for daemon in [owner, standby] {
            assert!(lease(daemon).await.persistent);
        }
        assert!(remote_lease_blocks_local_boot(standby.identity.host_id, 1, &lease(standby).await));

        stop(true).await;
        for daemon in [owner, standby] {
            assert!(lease(daemon).await.is_revoked());
        }
        owner.gossip_and_check_failover_once().await;
        let revoked = lease(standby).await;
        assert!(revoked.is_revoked() && revoked.owner_host_id == owner_id);
        let (id, arch) = (standby.identity.host_id, std::env::consts::ARCH);
        assert!(!should_take_over_expired_lease(&revoked, id, "b", arch, &[], u64::MAX));
        assert!(!remote_lease_blocks_local_boot(id, 1, &revoked));

        // The VM can be started again.
        stop(false).await;
        assert!(lease(standby).await.persistent);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_disk_root_is_committed_only_if_its_blocks_can_be_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let [daemon, peer] = &crate::daemon::tests::enrolled_pair_without_rootfs(dir.path()).await;
        daemon.reconcile_peers_once().await;
        let known = daemon.peers.lock().await[&peer.identity.host_id].clone();
        // Most hosts do not answer, so for most blocks too few shards are stored. Which ones follows from the random id of this host.
        for number in 1..=40 {
            let mut gone = known.clone();
            gone.meta.host_id = HostId([number; 32]);
            gone.meta.underlays = None;
            gone.connect_addr = "127.0.0.1:1".into();
            daemon.peers.lock().await.insert(gone.meta.host_id, gone);
        }
        let disks = daemon.config.state_dir.join("disks");
        fs::create_dir_all(&disks).unwrap();
        let mut refused = Vec::new();
        for content in 1..=20u8 {
            let name = format!("db{content}");
            let disk = disks.join(format!("{name}.ext4"));
            fs::write(&disk, vec![content; 4096]).unwrap();
            if daemon.sync_durable_disk_once(&name).await.is_ok() {
                fs::remove_file(&disk).unwrap();
                daemon.reconstruct_durable_disk(&name).await.unwrap();
                assert_eq!(fs::read(&disk).unwrap(), vec![content; 4096]);
            } else {
                assert!(daemon.disk_store.get_root(&name).unwrap().is_none());
                refused.push(name);
            }
        }
        assert!(!refused.is_empty());

        daemon.peers.lock().await.retain(|id, _| *id == peer.identity.host_id);
        for name in refused {
            daemon.sync_durable_disk_once(&name).await.unwrap();
        }
    }
}
