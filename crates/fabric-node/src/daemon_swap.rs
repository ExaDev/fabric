//! Swap of the VMs of this host: the peers of [`crate::swap_tier`] over the peer transport, the streams of guests, and the hand-over of a swap device when its VM moves to another host.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
#[cfg(unix)]
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use fabric_schema::identity::HostId;
use fabric_traits::{CasLeaseStore, FabricError, FabricResult};
use minicbor::{Decode, Encode};
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(unix)]
use crate::daemon::write_framed_bytes;
use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp};
use crate::daemon_m21::staged_by;
#[cfg(unix)]
use crate::output_hold::HeldStream;
use crate::shadow_epoch::Unacknowledged;
use crate::shadow_lease::VmStopped;
use crate::swap_tier::{
    SWAP_EXTENT_BYTES, SwapId, SwapPeers, SwapShard, SwapShardKey, SwapStore, swap_device_of_vm,
};

/// How long a peer may take to answer before it counts as silent. A read of a guest waits for this, and then asks the holders of the parity shards.
const SWAP_CALL_TIMEOUT: Duration = Duration::from_secs(2);
/// Time between two passes that move extents to peers.
const FLUSH_INTERVAL: Duration = Duration::from_millis(50);
/// Time between two looks at the free memory of this host, and between two checks of the holders.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(1);
/// Extents in one frame of a hand-over or of an epoch, which stays far below the limit of a peer frame.
pub(crate) const HANDOVER_BATCH: usize = 32;
/// Most bytes in one request of a guest.
pub(crate) const MAX_SWAP_REQUEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct HandoverExtent {
    #[n(0)]
    pub(crate) extent: u64,
    /// `None` for an extent that has become empty.
    #[cbor(n(1), with = "minicbor::bytes")]
    pub(crate) data: Option<Vec<u8>>,
}

/// Payload of [`PeerFrameOp::SwapHandover`].
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub(crate) enum SwapHandoverReq {
    /// Extents for the VM that the live migration `mig_id` restores.
    #[n(0)]
    Import {
        #[n(0)]
        mig_id: String,
        #[n(1)]
        extents: Vec<HandoverExtent>,
    },
    /// The migration failed, so the VM will not run on the receiver.
    #[n(1)]
    Abort {
        #[n(0)]
        dst_vm_id_hex: String,
    },
}

fn encode<T: Encode<()>>(message: &T) -> FabricResult<Vec<u8>> {
    minicbor::to_vec(message).map_err(|e| FabricError::InvalidState(format!("encode swap message: {e}")))
}

fn decode<'b, T: Decode<'b, ()>>(bytes: &'b [u8]) -> FabricResult<T> {
    minicbor::decode(bytes).map_err(|e| FabricError::InvalidState(format!("decode swap message: {e}")))
}

/// The enrolled peers of a daemon as holders of shards.
#[derive(Clone)]
pub struct DaemonSwapPeers(FabricDaemon);

impl DaemonSwapPeers {
    async fn call(&self, host: HostId, op: PeerFrameOp, payload: Vec<u8>) -> FabricResult<Vec<u8>> {
        let peer = self.0.peers.lock().await.get(&host).cloned();
        let peer = peer.ok_or_else(|| FabricError::Transport("the holder is no peer any more".into()))?;
        match tokio::time::timeout(SWAP_CALL_TIMEOUT, self.0.call_peer_entry(&peer, op, payload)).await {
            Ok(answer) => Ok(answer?.payload),
            Err(_) => Err(FabricError::Transport(format!("no answer from peer {}", peer.meta.node_name))),
        }
    }

    fn epoch_of(answer: &[u8]) -> FabricResult<[u8; 16]> {
        answer
            .try_into()
            .map_err(|_| FabricError::Transport("a swap epoch has 16 bytes".into()))
    }
}

#[async_trait]
impl SwapPeers for DaemonSwapPeers {
    async fn peers(&self) -> Vec<HostId> {
        let peers = self.0.peers.lock().await;
        // The layout of an extent follows the number of peers, so one that cannot hold a shard does not count.
        let holders = peers.iter().filter(|(_, peer)| self.0.is_swap_lender(peer));
        holders.map(|(host, _)| *host).collect()
    }

    async fn put(&self, holder: HostId, shard: SwapShard) -> FabricResult<[u8; 16]> {
        Self::epoch_of(&self.call(holder, PeerFrameOp::SwapShardPut, encode(&shard)?).await?)
    }

    async fn get(&self, holder: HostId, key: SwapShardKey) -> FabricResult<Vec<u8>> {
        self.call(holder, PeerFrameOp::SwapShardGet, encode(&key)?).await
    }

    async fn discard(&self, holder: HostId, key: SwapShardKey) -> FabricResult<()> {
        self.call(holder, PeerFrameOp::SwapShardDiscard, encode(&key)?).await.map(|_| ())
    }

    async fn epoch(&self, host: HostId) -> FabricResult<[u8; 16]> {
        Self::epoch_of(&self.call(host, PeerFrameOp::SwapEpoch, Vec::new()).await?)
    }
}

/// The swap device of a VM on its way to the host that the VM moves to.
pub(crate) struct SwapHandover {
    peer: PeerEntry,
    device: SwapId,
    /// Known once the receiver has staged the VM.
    target: Option<(String, String)>,
    sent: BTreeMap<u64, u64>,
}

impl SwapHandover {
    pub(crate) fn new(peer: &PeerEntry, src_vm_id_hex: &str) -> Self {
        Self {
            peer: peer.clone(),
            device: swap_device_of_vm(src_vm_id_hex),
            target: None,
            sent: BTreeMap::new(),
        }
    }

    pub(crate) fn staged(&mut self, mig_id: &str, dst_vm_id_hex: &str) {
        self.target = Some((mig_id.to_string(), dst_vm_id_hex.to_string()));
    }

    /// The version of each extent that the receiver has.
    pub(crate) fn into_sent(self) -> BTreeMap<u64, u64> {
        self.sent
    }
}

impl FabricDaemon {
    /// The store of this host whose swap extents spread over the memory of its peers. What serves a swap device of a VM uses the device [`swap_device_of_vm`] of this store, so that all of them see the same pages.
    #[must_use]
    pub fn swap_store(&self) -> SwapStore<DaemonSwapPeers> {
        SwapStore::new(Arc::clone(&self.swap_tier), DaemonSwapPeers(self.clone()))
    }

    /// Bytes of memory of this host that hold swap, for its own VMs and for peers.
    pub(crate) fn committed_swap_bytes(&self) -> u64 {
        self.swap_tier.resident_bytes() + self.swap_shards.bytes()
    }

    fn is_swap_lender(&self, peer: &PeerEntry) -> bool {
        let op = PeerFrameOp::SwapShardPut;
        self.check_crosses(op, peer.meta.host_id).is_ok() && peer.check_understands(op).is_ok()
    }

    /// Boot swap capacity from the local host and connected lenders with healthy memory headroom, with a floor for already committed swap.
    pub(crate) async fn fleet_swap_ceiling(
        &self,
        local: &crate::sizing::HostHeadroomSample,
        memory_bytes: u64,
        committed_swap_bytes: u64,
    ) -> u64 {
        let peers = self.peers.lock().await;
        let samples: Vec<_> = peers
            .values()
            .filter(|peer| self.is_swap_lender(peer))
            .map(|peer| crate::sizing::HostHeadroomSample::of_peer(&peer.meta))
            .collect();
        crate::sizing::compute_fleet_swap_ceiling_bytes(local, &samples, memory_bytes, committed_swap_bytes)
    }

    /// Discard the swap of a VM that does not run here any more.
    pub(crate) async fn release_swap(&self, vm_id_hex: &str) -> FabricResult<()> {
        self.swap_tier.release(swap_device_of_vm(vm_id_hex)).await
    }

    pub(crate) fn spawn_swap_maintenance(&self) {
        let daemon = self.clone();
        tokio::spawn(async move {
            let peers = DaemonSwapPeers(daemon.clone());
            loop {
                tokio::select! {
                    () = daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(FLUSH_INTERVAL) => {
                        if let Err(e) = daemon.swap_tier.flush(&peers).await {
                            eprintln!("fabricd: move swap to peers: {e}");
                        }
                    }
                }
            }
        });
        let daemon = self.clone();
        tokio::spawn(async move {
            let peers = DaemonSwapPeers(daemon.clone());
            loop {
                tokio::select! {
                    () = daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(MAINTENANCE_INTERVAL) => {
                        if let Err(e) = daemon.maintain_swap_once(&peers).await {
                            eprintln!("fabricd: maintain swap: {e}");
                        }
                    }
                }
            }
        });
    }

    async fn maintain_swap_once(&self, peers: &DaemonSwapPeers) -> FabricResult<()> {
        let daemon = self.clone();
        // The report of the load reads files of the kernel.
        let short = tokio::task::spawn_blocking(move || {
            remexec::warm::needs_memory(&daemon.local_meta().load())
        });
        let short = short.await.map_err(|e| FabricError::Transport(format!("join memory probe: {e}")))?;
        self.swap_tier.set_short_of_memory(short);
        self.swap_tier.repair(peers).await?;
        self.swap_shards.drop_orphans(peers, BootTime::now()).await
    }

    pub(crate) async fn handle_swap_peer_op(
        &self,
        sender: HostId,
        op: PeerFrameOp,
        payload: &[u8],
    ) -> Option<FabricResult<(PeerFrameOp, Vec<u8>)>> {
        let answer = match op {
            PeerFrameOp::SwapShardPut => self.hold_swap_shard(sender, payload).await,
            PeerFrameOp::SwapShardGet => match decode(payload) {
                Ok(key) => self.swap_shards.get(sender, key).await,
                Err(e) => Err(e),
            },
            PeerFrameOp::SwapShardDiscard => match decode(payload) {
                Ok(key) => self.swap_shards.discard(sender, key).await.map(|()| Vec::new()),
                Err(e) => Err(e),
            },
            PeerFrameOp::SwapEpoch => Ok(self.swap_tier.epoch().to_vec()),
            PeerFrameOp::SwapHandover => self.receive_swap(sender, payload).await.map(|()| Vec::new()),
            _ => return None,
        };
        Some(answer.map(|payload| (op, payload)))
    }

    async fn hold_swap_shard(&self, sender: HostId, payload: &[u8]) -> FabricResult<Vec<u8>> {
        let short = self.swap_tier.is_short_of_memory();
        self.swap_shards.put(sender, decode(payload)?, short).await?;
        Ok(self.swap_tier.epoch().to_vec())
    }

    async fn receive_swap(&self, sender: HostId, payload: &[u8]) -> FabricResult<()> {
        match decode(payload)? {
            SwapHandoverReq::Import { mig_id, extents } => {
                let kvm = self
                    .live_mig_staging
                    .lock()
                    .await
                    .get(&mig_id)
                    .filter(|st| st.source_host == sender)
                    .map(|st| st.dst_vm_id_hex.clone());
                let staged = match kvm {
                    Some(vm_id_hex) => Some(vm_id_hex),
                    None => {
                        let mut staging = self.core_vmm_mig_staging.lock().await;
                        staged_by(&mut staging, &mig_id, sender).map(|st| st.dst_vm_id_hex.clone())
                    }
                };
                let vm_id_hex =
                    staged.ok_or_else(|| FabricError::NotFound("this host sends no such live migration".into()))?;
                self.apply_swap(&vm_id_hex, extents).await
            }
            SwapHandoverReq::Abort { dst_vm_id_hex } => {
                // A migration can fail for its source after the VM has started here, and then the VM needs its swap.
                if self.vms.lock().await.contains_key(&dst_vm_id_hex) {
                    return Err(FabricError::Denied(format!("vm {dst_vm_id_hex} runs here")));
                }
                let of_another = |vm: &str, source: HostId| vm == dst_vm_id_hex && source != sender;
                if self.live_mig_staging.lock().await.values().any(|st| of_another(&st.dst_vm_id_hex, st.source_host))
                    || self.core_vmm_mig_staging.lock().await.values().any(|st| of_another(&st.dst_vm_id_hex, st.source_host))
                {
                    return Err(FabricError::Denied(format!("another host moves vm {dst_vm_id_hex} here")));
                }
                self.release_swap(&dst_vm_id_hex).await
            }
        }
    }

    /// Bring `extents` of the swap of a VM that is staged here up to date.
    pub(crate) async fn apply_swap(&self, vm_id_hex: &str, extents: Vec<HandoverExtent>) -> FabricResult<()> {
        let (device, store) = (swap_device_of_vm(vm_id_hex), self.swap_store());
        for HandoverExtent { extent, data } in extents {
            let offset = extent
                .checked_mul(SWAP_EXTENT_BYTES)
                .ok_or_else(|| FabricError::InvalidState(format!("swap extent {extent} is out of range")))?;
            match data {
                Some(data) => store.write_swap_extent(device, offset, &data).await?,
                None => store.discard_swap_extent(device, offset, SWAP_EXTENT_BYTES).await?,
            }
        }
        Ok(())
    }

    async fn send_swap_batch(&self, handover: &mut SwapHandover) -> FabricResult<bool> {
        let Some((mig_id, _)) = handover.target.clone() else {
            return Err(FabricError::InvalidState("no VM is staged for this swap".into()));
        };
        let peers = DaemonSwapPeers(self.clone());
        let changes = self
            .swap_tier
            .changes(&peers, handover.device, &mut handover.sent, HANDOVER_BATCH)
            .await?;
        if changes.is_empty() {
            return Ok(false);
        }
        let extents = changes
            .into_iter()
            .map(|(extent, data)| HandoverExtent { extent, data })
            .collect();
        self.call_swap_handover(&handover.peer, &SwapHandoverReq::Import { mig_id, extents }).await?;
        Ok(true)
    }

    async fn call_swap_handover(&self, peer: &PeerEntry, req: &SwapHandoverReq) -> FabricResult<()> {
        self.call_peer_entry(peer, PeerFrameOp::SwapHandover, encode(req)?).await.map(|_| ())
    }

    /// Send the swap of a VM that still runs. One pass over the device, since the guest can write faster than any number of passes; [`Self::finish_swap_handover`] sends the rest.
    pub(crate) async fn precopy_swap(&self, handover: &mut SwapHandover) -> FabricResult<()> {
        let batches = self.swap_tier.extent_count(handover.device).div_ceil(HANDOVER_BATCH);
        for _ in 0..batches {
            self.send_swap_batch(handover).await?;
        }
        Ok(())
    }

    /// Send all that changed since. The VM is paused, so this ends, and a write that the guest has not seen acknowledged is one that it repeats on the new host.
    pub(crate) async fn finish_swap_handover(&self, handover: &mut SwapHandover) -> FabricResult<()> {
        while self.send_swap_batch(handover).await? {}
        Ok(())
    }

    /// Tell the receiver of a migration that failed to discard what it got. The device here is untouched.
    pub(crate) async fn abort_swap_handover(&self, handover: SwapHandover) {
        let (Some((_, dst_vm_id_hex)), false) = (handover.target, handover.sent.is_empty()) else {
            return;
        };
        let abort = SwapHandoverReq::Abort { dst_vm_id_hex };
        if let Err(e) = self.call_swap_handover(&handover.peer, &abort).await {
            eprintln!("fabricd: discard the swap of a failed migration on its receiver: {e}");
        }
    }

    /// Add to `changes` what the VM has changed in its swap since the last epoch, and hold that back from peers until the shadow has it. The VM is stopped, so this ends, and a write that the guest has not seen acknowledged is one that it repeats at the shadow.
    pub(crate) async fn collect_swap(&self, vm_id_hex: &str, _: &VmStopped, changes: &mut Unacknowledged) -> FabricResult<()> {
        let (device, peers) = (swap_device_of_vm(vm_id_hex), DaemonSwapPeers(self.clone()));
        // Before the extents are read, so that one that still changes waits for the next epoch.
        let version = self.swap_tier.next_version();
        loop {
            let changed = self.swap_tier.changes(&peers, device, &mut changes.swap_versions, HANDOVER_BATCH).await?;
            if changed.is_empty() {
                break;
            }
            changes.add_swap_extents(changed);
        }
        self.output_holds.of(vm_id_hex).cover_swap(version);
        Ok(())
    }

    /// Serve one swap request that came in a frame of its own.
    #[cfg(unix)]
    pub(crate) async fn serve_swap_request(
        &self,
        vm_id_hex: &str,
        request: GuestFleetReq,
    ) -> FabricResult<GuestFleetResp> {
        let (device, store) = (swap_device_of_vm(vm_id_hex), self.swap_store());
        match request {
            GuestFleetReq::SwapWrite { offset, data } => {
                store.write_swap_extent(device, offset, &data).await?;
                Ok(GuestFleetResp::SwapAck)
            }
            GuestFleetReq::SwapRead { offset, len } => {
                if usize::try_from(len).map_or(true, |len| len > MAX_SWAP_REQUEST_BYTES) {
                    return Err(FabricError::Denied(format!("swap read of {len} bytes")));
                }
                let data = store.read_swap_extent(device, offset, u64::from(len)).await?;
                Ok(GuestFleetResp::SwapData(data))
            }
            GuestFleetReq::SwapDiscard { offset, len } => {
                store.discard_swap_extent(device, offset, u64::from(len)).await?;
                Ok(GuestFleetResp::SwapAck)
            }
            other => Err(FabricError::InvalidState(format!("not a swap request: {other:?}"))),
        }
    }

    /// Serve a persistent raw binary swap stream after `GuestFleetReq::SwapStream`.
    #[cfg(unix)]
    pub(crate) async fn serve_swap_stream(
        &self,
        vm_id_hex: &str,
        stream: &mut HeldStream,
    ) -> FabricResult<()> {
        let io = |e: std::io::Error| FabricError::Transport(format!("swap stream: {e}"));
        let ready = encode(&GuestFleetResp::StreamReady)?;
        write_framed_bytes(stream, &ready).await?;
        let (device, store) = (swap_device_of_vm(vm_id_hex), self.swap_store());
        let mut body = Vec::new();
        loop {
            let op = match stream.read_u8().await {
                Ok(op) => op,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(io(e)),
            };
            let offset = stream.read_u64_le().await.map_err(io)?;
            let len = stream.read_u32_le().await.map_err(io)?;
            let too_long = usize::try_from(len).map_or(true, |len| len > MAX_SWAP_REQUEST_BYTES);
            if too_long || op > 2 {
                stream.write_all(&[1, 0, 0, 0, 0]).await.map_err(io)?;
                return Err(FabricError::Denied(format!("swap operation {op} of {len} bytes")));
            }
            let answer = match op {
                0 => store.read_swap_extent(device, offset, u64::from(len)).await,
                1 => {
                    body.clear();
                    (&mut *stream).take(u64::from(len)).read_to_end(&mut body).await.map_err(io)?;
                    store.write_swap_extent(device, offset, &body).await.map(|()| Vec::new())
                }
                _ => store
                    .discard_swap_extent(device, offset, u64::from(len))
                    .await
                    .map(|()| Vec::new()),
            };
            match answer {
                Ok(data) => {
                    // A read answers with as many bytes as it was asked for, and the others with none.
                    let answered = if op == 0 { len } else { 0 };
                    stream.write_u8(0).await.map_err(io)?;
                    stream.write_u32_le(answered).await.map_err(io)?;
                    stream.write_all(&data).await.map_err(io)?;
                }
                Err(e) => {
                    eprintln!("fabricd: swap of vm {vm_id_hex}: {e}");
                    stream.write_all(&[1, 0, 0, 0, 0]).await.map_err(io)?;
                }
            }
            stream.flush().await.map_err(io)?;
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use tokio::net::UnixStream;

    use super::*;
    use crate::daemon::DaemonConfig;
    use crate::daemon::tests::track_fake_vm;
    use crate::daemon_m21::tests::staged_vm;
    use crate::warm_vms::WithHostKernel;
    use crate::workspace::LocalHostCapabilities;

    const EXTENT: usize = SWAP_EXTENT_BYTES as usize;

    /// Daemons that are all enrolled with the first, which is a peer of each.
    async fn swap_cluster(dir: &std::path::Path, count: usize) -> Vec<FabricDaemon> {
        let mut cluster: Vec<FabricDaemon> = Vec::new();
        for number in 0..count {
            let name = format!("n{number}");
            crate::membership::tests::found_one_fabric(dir, &[&name]);
            let config = DaemonConfig {
                state_dir: dir.join(&name),
                socket_path: dir.join(format!("{name}.sock")),
                node_name: name,
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                bootstrap_peers: Vec::new(),
            };
            // A host of unknown size is never short of memory by its free bytes, so the maintenance leaves alone what a test sets.
            let mut host_caps = LocalHostCapabilities::probe();
            host_caps.mem_total_bytes = 0;
            let daemon = FabricDaemon::start_on_host(config, None, Vec::new(), host_caps, Arc::new(WithHostKernel)).await.unwrap();
            if let Some(first) = cluster.first() {
                first.enroll_peer(daemon.identity.host_id).await.unwrap();
                daemon.enroll_peer(first.identity.host_id).await.unwrap();
                daemon.join_peer(&first.listen_addr().to_string()).await.unwrap();
            }
            cluster.push(daemon);
        }
        if let Some(first) = cluster.first() {
            first.reconcile_peers_once().await;
            assert_eq!(first.peers.lock().await.len(), count - 1);
        }
        cluster
    }

    async fn run_vm(daemon: &FabricDaemon, dir: &std::path::Path, vm_id: [u8; 16]) -> String {
        track_fake_vm(daemon, vm_id, None, dir.join("no-agent.sock")).await
    }

    fn pattern(seed: u8, len: usize) -> Vec<u8> {
        (0..len).map(|at| seed ^ (at / 4096 + at % 251) as u8 | 1).collect()
    }

    /// Move all swap of `daemon` to its peers and free the memory it took.
    async fn move_out(daemon: &FabricDaemon) {
        let peers = DaemonSwapPeers(daemon.clone());
        for _ in 0..1_000 {
            // The maintenance of the daemon may have set it back.
            daemon.swap_tier.set_short_of_memory(true);
            daemon.swap_tier.flush(&peers).await.unwrap();
            if daemon.swap_tier.resident_bytes() == 0 {
                daemon.swap_tier.set_short_of_memory(false);
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the swap does not leave the host");
    }

    /// Let peers take swap, whatever the memory of the host that runs the test.
    fn have_memory(daemons: &[FabricDaemon]) {
        for daemon in daemons {
            daemon.swap_tier.set_short_of_memory(false);
        }
    }

    /// A guest that has opened its swap stream.
    struct SwapGuest(UnixStream);

    impl SwapGuest {
        async fn open(daemon: &FabricDaemon, vm_id_hex: &str) -> Self {
            let (mut guest, host) = UnixStream::pair().unwrap();
            let (daemon, vm) = (daemon.clone(), vm_id_hex.to_string());
            tokio::spawn(async move { daemon.serve_guest_fleet_unix_stream(Some(&vm), host).await });
            let request = minicbor::to_vec(&GuestFleetReq::SwapStream).unwrap();
            write_framed_bytes(&mut guest, &request).await.unwrap();
            let answer = crate::daemon::read_framed_bytes(&mut guest).await.unwrap();
            assert!(matches!(minicbor::decode(&answer).unwrap(), GuestFleetResp::StreamReady));
            Self(guest)
        }

        /// The status and the data that the host answers with.
        async fn call(&mut self, op: u8, offset: u64, len: usize, data: &[u8]) -> (u8, Vec<u8>) {
            self.0.write_u8(op).await.unwrap();
            self.0.write_u64_le(offset).await.unwrap();
            self.0.write_u32_le(len as u32).await.unwrap();
            self.0.write_all(data).await.unwrap();
            let status = self.0.read_u8().await.unwrap();
            let mut answer = vec![0; self.0.read_u32_le().await.unwrap() as usize];
            self.0.read_exact(&mut answer).await.unwrap();
            (status, answer)
        }
    }

    #[tokio::test]
    async fn fleet_swap_ceiling_counts_only_eligible_lenders() {
        use crate::daemon::tests::pair_of_two_fabrics;
        use crate::peering::tests::grant;
        use crate::sizing::{HostHeadroomSample, MAX_HEALTHY_PSI_MEM_BP};

        const GIB: u64 = 1 << 30;
        let dir = tempfile::tempdir().unwrap();
        let [origin, foreign] = &pair_of_two_fabrics(dir.path()).await;
        let foreign_id = foreign.identity.host_id;
        let member_id = HostId([7; 32]);
        let local = HostHeadroomSample {
            node_name: "origin".into(),
            arch: std::env::consts::ARCH.into(),
            cpu_cores: 4,
            mem_total_bytes: 16 * GIB,
            mem_free_bytes: 16 * GIB,
            psi_mem_bp: 0,
            is_local: true,
        };
        {
            let mut peers = origin.peers.lock().await;
            let foreign = peers.get_mut(&foreign_id).unwrap();
            foreign.meta.mem_free_bytes = Some(64 * GIB);
            foreign.meta.psi_mem_some_avg10_bp = Some(0);
            let mut member = foreign.clone();
            member.meta.host_id = member_id;
            member.meta.fabric_id = Some(origin.identity.fabric_id);
            member.meta.mem_free_bytes = Some(16 * GIB);
            peers.insert(member_id, member);
        }
        let ceiling = |committed| origin.fleet_swap_ceiling(&local, GIB, committed);
        assert_eq!(ceiling(0).await, 16 * GIB);
        assert_eq!(ceiling(20 * GIB).await, 20 * GIB);
        let lenders = DaemonSwapPeers(origin.clone());
        assert_eq!(lenders.peers().await, [member_id]);
        assert!(matches!(
            foreign.check_crosses(PeerFrameOp::SwapShardPut, origin.identity.host_id),
            Err(FabricError::Denied(_))
        ));

        grant(foreign, origin).await;
        assert_eq!(ceiling(0).await, 48 * GIB);
        foreign.check_crosses(PeerFrameOp::SwapShardPut, origin.identity.host_id).unwrap();
        assert!(lenders.peers().await.contains(&foreign_id));
        {
            let mut peers = origin.peers.lock().await;
            peers.get_mut(&foreign_id).unwrap().meta.psi_mem_some_avg10_bp = Some(MAX_HEALTHY_PSI_MEM_BP);
        }
        assert_eq!(ceiling(0).await, 16 * GIB);
        {
            let mut peers = origin.peers.lock().await;
            let meta = &mut peers.get_mut(&foreign_id).unwrap().meta;
            meta.psi_mem_some_avg10_bp = Some(0);
            meta.capabilities.as_mut().unwrap().retain(|name| name != "peer_swap");
        }
        assert_eq!(ceiling(0).await, 16 * GIB);
        assert_eq!(lenders.peers().await, [member_id]);
    }

    #[tokio::test]
    async fn a_guest_reads_its_swap_after_a_peer_that_held_it_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let cluster = swap_cluster(dir.path(), 4).await;
        let (origin, peers) = cluster.split_first().unwrap();
        let mut guest = SwapGuest::open(origin, "aa").await;
        let bytes = pattern(1, 6 * EXTENT);
        assert_eq!(guest.call(1, 0, bytes.len(), &bytes).await, (0, Vec::new()));
        have_memory(peers);
        move_out(origin).await;
        assert!(peers.iter().all(|peer| peer.swap_shards.bytes() > 0));

        peers[0].shutdown();
        let (status, read) = guest.call(0, 0, bytes.len(), &[]).await;
        assert_eq!(status, 0);
        assert!(read == bytes);

        // An extent that has lost more holders than it has parity shards is gone, and the guest has to hear of it.
        let mut guest = SwapGuest::open(origin, "bb").await;
        drop(guest.call(1, 0, EXTENT, &pattern(2, EXTENT)).await);
        move_out(origin).await;
        for peer in &peers[1..] {
            peer.shutdown();
            assert!(closes(peer.listen_addr()).await);
            origin.swap_tier.count_as_lost(peer.identity.host_id);
        }
        assert_eq!(guest.call(0, 0, EXTENT, &[]).await, (1, Vec::new()));
    }

    #[tokio::test]
    async fn every_client_of_a_vm_sees_one_swap_device_and_no_other_vm_does() {
        let dir = tempfile::tempdir().unwrap();
        let [daemon] = &swap_cluster(dir.path(), 1).await[..] else {
            panic!("one daemon");
        };
        daemon.swap_tier.set_short_of_memory(false);
        let bytes = pattern(1, 4096);
        // A block device of the hypervisor writes through the store, and the network block device of the guest through its stream.
        let store: Arc<dyn CasLeaseStore> = Arc::new(daemon.swap_store());
        store.write_swap_extent(swap_device_of_vm("aa"), 4096, &bytes).await.unwrap();
        let mut guest = SwapGuest::open(daemon, "aa").await;
        assert!(guest.call(0, 4096, 4096, &[]).await == (0, bytes.clone()));
        assert_eq!(guest.call(1, 8192, 4096, &bytes).await.0, 0);
        assert!(store.read_swap_extent(swap_device_of_vm("aa"), 8192, 4096).await.unwrap() == bytes);
        assert_eq!(guest.call(2, 4096, 4096, &[]).await.0, 0);
        assert!(guest.call(0, 4096, 4096, &[]).await == (0, vec![0; 4096]));

        let mut other = SwapGuest::open(daemon, "bb").await;
        assert!(other.call(0, 8192, 4096, &[]).await == (0, vec![0; 4096]));
        // Not whole pages.
        assert_eq!(guest.call(0, 1, 4096, &[]).await.0, 1);
        assert!(guest.call(0, 8192, 4096, &[]).await == (0, bytes));
    }

    /// Whether an address stops taking connections.
    async fn closes(address: std::net::SocketAddr) -> bool {
        let poll = move || {
            let end = std::time::Instant::now() + Duration::from_secs(10);
            while std::net::TcpStream::connect(address).is_ok() {
                if std::time::Instant::now() > end {
                    return false;
                }
            }
            true
        };
        tokio::task::spawn_blocking(poll).await.unwrap()
    }

    /// The accept loop takes a connection and the shutdown in any order when it has both, so one daemon would show a lost shutdown only at times.
    #[tokio::test]
    async fn a_daemon_that_stops_while_it_gets_connections_closes_its_address() {
        let dir = tempfile::tempdir().unwrap();
        for daemon in swap_cluster(dir.path(), 8).await {
            let closed = tokio::spawn(closes(daemon.listen_addr()));
            tokio::time::sleep(Duration::from_millis(20)).await;
            daemon.shutdown();
            assert!(closed.await.unwrap(), "the address stays open");
        }
    }

    #[tokio::test]
    async fn a_stream_without_a_vm_has_no_swap() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = &swap_cluster(dir.path(), 1).await[0];
        let (mut guest, host) = UnixStream::pair().unwrap();
        let request = minicbor::to_vec(&GuestFleetReq::SwapRead { offset: 0, len: 4096 }).unwrap();
        write_framed_bytes(&mut guest, &request).await.unwrap();
        let served = daemon.serve_guest_fleet_unix_stream(None, host).await;
        assert!(matches!(served, Err(FabricError::Denied(_))));
    }

    #[tokio::test]
    async fn swap_goes_with_a_vm_that_migrates() {
        let dir = tempfile::tempdir().unwrap();
        let cluster = swap_cluster(dir.path(), 2).await;
        let [source, receiver] = &cluster[..] else {
            panic!("two daemons");
        };
        have_memory(&cluster);
        let peer = source.peers.lock().await[&receiver.identity.host_id].clone();
        let target = "bb".repeat(16);
        let (from, to) = (swap_device_of_vm("aa"), swap_device_of_vm(&target));
        let (sent, received) = (source.swap_store(), receiver.swap_store());
        let mut bytes = pattern(1, (HANDOVER_BATCH + 2) * EXTENT);
        sent.write_swap_extent(from, 0, &bytes).await.unwrap();

        let mut handover = SwapHandover::new(&peer, "aa");
        handover.staged("mig-1", &target);
        // The receiver takes swap only for a VM that it has staged.
        assert!(source.precopy_swap(&mut handover).await.is_err());
        let mut handover = SwapHandover::new(&peer, "aa");
        handover.staged("mig-1", &target);
        let room = receiver.admit_guest(None, 1, 64 << 20).await.unwrap();
        let mut staged = staged_vm(dir.path(), &target, false, BootTime::now().as_millis(), room);
        staged.source_host = source.identity.host_id;
        receiver.core_vmm_mig_staging.lock().await.insert("mig-1".into(), staged);
        source.precopy_swap(&mut handover).await.unwrap();

        // The guest runs on until it is paused.
        let changed = pattern(0x80, 4096);
        bytes[EXTENT..EXTENT + 4096].copy_from_slice(&changed);
        sent.write_swap_extent(from, SWAP_EXTENT_BYTES, &changed).await.unwrap();
        let last = bytes.len() - EXTENT;
        bytes[last..].fill(0);
        sent.discard_swap_extent(from, last as u64, SWAP_EXTENT_BYTES).await.unwrap();
        source.finish_swap_handover(&mut handover).await.unwrap();
        let read = received.read_swap_extent(to, 0, bytes.len() as u64).await.unwrap();
        assert!(read == bytes);

        // A VM that started on the receiver keeps its swap even if the source thinks that the migration failed.
        assert_eq!(run_vm(receiver, dir.path(), [0xbb; 16]).await, target);
        source.abort_swap_handover(handover).await;
        let read = received.read_swap_extent(to, 0, bytes.len() as u64).await.unwrap();
        assert!(read == bytes);
        receiver.vms.lock().await.clear();
        let mut handover = SwapHandover::new(&peer, "aa");
        handover.staged("mig-1", &target);
        source.finish_swap_handover(&mut handover).await.unwrap();
        source.abort_swap_handover(handover).await;
        assert_eq!(receiver.swap_tier.resident_bytes(), 0);
        let kept = sent.read_swap_extent(from, 0, bytes.len() as u64).await.unwrap();
        assert!(kept == bytes);
    }

    #[tokio::test]
    async fn a_peer_that_does_not_report_swap_is_sent_none() {
        let dir = tempfile::tempdir().unwrap();
        let cluster = swap_cluster(dir.path(), 3).await;
        have_memory(&cluster);
        let origin = &cluster[0];
        let older = cluster[1].identity.host_id;
        // What the older peer would get arrives here.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let peer = {
            let mut peers = origin.peers.lock().await;
            let peer = peers.get_mut(&older).unwrap();
            peer.connect_addr = listener.local_addr().unwrap().to_string();
            peer.meta.underlays = None;
            peer.meta.capabilities.as_mut().unwrap().retain(|name| name != "peer_swap");
            peer.clone()
        };
        let refused = |result: FabricResult<()>| {
            let error = result.unwrap_err();
            assert!(matches!(&error, FabricError::Unsupported(why) if why.contains("peer_swap")), "{error}");
        };

        let peers = DaemonSwapPeers(origin.clone());
        assert_eq!(peers.peers().await, [cluster[2].identity.host_id]);
        let key = SwapShardKey { origin_epoch: [1; 16], swap_id: swap_device_of_vm("aa"), extent: 0 };
        refused(peers.put(older, SwapShard { key, data: vec![1] }).await.map(drop));
        refused(peers.get(older, key).await.map(drop));
        refused(peers.discard(older, key).await);
        refused(peers.epoch(older).await.map(drop));

        origin.swap_store().write_swap_extent(key.swap_id, 0, &pattern(1, EXTENT)).await.unwrap();
        let mut handover = SwapHandover::new(&peer, "aa");
        handover.staged("mig-1", "bb");
        refused(origin.precopy_swap(&mut handover).await);
        let abort = SwapHandoverReq::Abort { dst_vm_id_hex: "bb".into() };
        refused(origin.call_swap_handover(&peer, &abort).await);
        let none = listener.accept().unwrap_err();
        assert_eq!(none.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn the_swap_of_a_vm_ends_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = &swap_cluster(dir.path(), 1).await[0];
        daemon.swap_tier.set_short_of_memory(false);
        let vm = run_vm(daemon, dir.path(), [0xaa; 16]).await;
        let store = daemon.swap_store();
        store.write_swap_extent(swap_device_of_vm(&vm), 0, &pattern(1, EXTENT)).await.unwrap();
        assert_eq!(daemon.committed_swap_bytes(), SWAP_EXTENT_BYTES);
        // Whether the driver knew the VM does not matter to its swap.
        drop(daemon.stop_local_vm_internal(&vm, false).await);
        assert_eq!(daemon.committed_swap_bytes(), 0);
    }

    #[tokio::test]
    async fn an_epoch_carries_the_swap_that_changed_since_the_one_that_the_shadow_has() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = &swap_cluster(dir.path(), 1).await[0];
        daemon.swap_tier.set_short_of_memory(false);
        let (from, to, store) = (swap_device_of_vm("aa"), swap_device_of_vm("bb"), daemon.swap_store());
        let mut bytes = pattern(1, (HANDOVER_BATCH + 2) * EXTENT);
        store.write_swap_extent(from, 0, &bytes).await.unwrap();
        let carried = |changes: &Unacknowledged| changes.frames(1).flat_map(|part| part.swap_extents).collect::<Vec<_>>();

        let mut changes = Unacknowledged::default();
        daemon.collect_swap("aa", &VmStopped::for_test(), &mut changes).await.unwrap();
        assert_eq!(carried(&changes).len(), HANDOVER_BATCH + 2);
        // That epoch is lost, so the next one carries the newest state of the same extents.
        bytes[..EXTENT].fill(0);
        store.discard_swap_extent(from, 0, SWAP_EXTENT_BYTES).await.unwrap();
        bytes[EXTENT..2 * EXTENT].copy_from_slice(&pattern(9, EXTENT));
        store.write_swap_extent(from, SWAP_EXTENT_BYTES, &pattern(9, EXTENT)).await.unwrap();
        daemon.collect_swap("aa", &VmStopped::for_test(), &mut changes).await.unwrap();
        let extents = carried(&changes);
        assert_eq!(extents.len(), HANDOVER_BATCH + 2);
        assert!(extents[0].data.is_none());
        daemon.apply_swap("bb", extents).await.unwrap();
        assert!(store.read_swap_extent(to, 0, bytes.len() as u64).await.unwrap() == bytes);

        changes.acknowledge();
        store.write_swap_extent(from, 0, &pattern(5, EXTENT)).await.unwrap();
        daemon.collect_swap("aa", &VmStopped::for_test(), &mut changes).await.unwrap();
        let extents = carried(&changes);
        assert_eq!(extents.iter().map(|extent| extent.extent).collect::<Vec<_>>(), [0]);
    }

    #[tokio::test]
    async fn a_revoked_peer_leaves_no_shards_behind() {
        let dir = tempfile::tempdir().unwrap();
        let cluster = swap_cluster(dir.path(), 3).await;
        have_memory(&cluster);
        let store = cluster[0].swap_store();
        store.write_swap_extent(swap_device_of_vm("aa"), 0, &pattern(1, EXTENT)).await.unwrap();
        move_out(&cluster[0]).await;
        assert!(cluster[1].swap_shards.bytes() > 0);
        cluster[1].revoke_peer(cluster[0].identity.host_id).await.unwrap();
        assert_eq!(cluster[1].swap_shards.bytes(), 0);
    }
}
