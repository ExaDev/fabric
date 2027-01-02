//! The `class = ephemeral-swap` tier: guest swap kept as encrypted `(k, m)` stripes in the memory of peers.
//!
//! [`SwapStore`] is the [`CasLeaseStore`] that serves swap devices. A write lands in the store of this host, and [`SwapTier::flush`] then encrypts each extent, codes it into shards and puts every shard on another peer, after which the copy here can go. All bytes, here and on a peer, are in the swap operations of a [`CasLeaseStore`]; this module keeps only where they are.
//!
//! A read that cannot be answered with the bytes last written is an error. Zeros are returned only for pages that were never written or were discarded, because a guest takes whatever a swap device returns for its own memory.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::{Digest32, FencingToken, LeaseRecord};
use fabric_schema::runtime::ArtifactRoot;
use fabric_schema::tree::{CAS_CHUNK_BYTES, TreeDiff};
use fabric_traits::{
    CasLeaseStore, ExtentCommitResult, FabricError, FabricResult, ReconcileReport, swap_pages,
};
use minicbor::{Decode, Encode};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;

use crate::durable_disk::{rs_decode_block, rs_encode_block};
use crate::output_hold::OutputHolds;

/// Size of the unit that is encrypted, coded and moved as one.
pub const SWAP_EXTENT_BYTES: u64 = 64 * 1024;
const EXTENT_LEN: usize = SWAP_EXTENT_BYTES as usize;

/// Extents that one [`SwapTier::flush`] sends, and that it recovers from a lost holder, so that a pass is bounded.
const FLUSH_BATCH: usize = 64;
/// Extents in flight to peers at the same time.
const FLUSH_CONCURRENCY: usize = 16;
/// How long a peer that failed to answer, or refused a shard, is left out of new stripes.
const SUSPECT_MS: u64 = 5_000;
/// How long a peer must have failed to answer before its shards count as lost, so that they are coded again and a read that needs them fails.
const LOST_MS: u64 = 30_000;
/// The pause before a read asks silent holders again.
const READ_RETRY: Duration = Duration::from_millis(250);
/// How long a holder keeps the shards of an origin that it cannot reach.
const ORIGIN_GRACE_MS: u64 = 600_000;

/// A swap device, as in the swap operations of [`CasLeaseStore`].
pub type SwapId = [u8; 16];

/// The swap device of a VM of this host. Everything that serves swap to the VM uses this device, be it the network block device in the guest or a block device of the hypervisor.
pub fn swap_device_of_vm(vm_id_hex: &str) -> SwapId {
    short_hash(b"fabric/swap-device/v1", &[vm_id_hex.as_bytes()])
}

fn short_hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    let mut out = [0u8; 16];
    hasher.finalize_xof().fill(&mut out);
    out
}

pub(crate) fn random_bytes<const N: usize>() -> FabricResult<[u8; N]> {
    <[u8; N]>::try_generate()
        .map_err(|e| FabricError::Transport(format!("read random bytes from the system: {e}")))
}

/// A panic elsewhere leaves these maps whole, since no change of them spans a call that can panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Messages between an origin and a holder
// ---------------------------------------------------------------------------

/// Names a shard to its holder, together with the origin that sent the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SwapShardKey {
    /// Drawn by the origin at every start. Its earlier shards have no reader.
    #[cbor(n(0), with = "minicbor::bytes")]
    pub origin_epoch: [u8; 16],
    #[cbor(n(1), with = "minicbor::bytes")]
    pub swap_id: SwapId,
    #[n(2)]
    pub extent: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SwapShard {
    #[n(0)]
    pub key: SwapShardKey,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub data: Vec<u8>,
}

/// The peers that can hold shards, as this host reaches them.
#[async_trait]
pub trait SwapPeers: Clone + Send + Sync + 'static {
    async fn peers(&self) -> Vec<HostId>;
    /// Returns the epoch of the holder, as [`SwapPeers::epoch`] does.
    async fn put(&self, holder: HostId, shard: SwapShard) -> FabricResult<[u8; 16]>;
    async fn get(&self, holder: HostId, key: SwapShardKey) -> FabricResult<Vec<u8>>;
    async fn discard(&self, holder: HostId, key: SwapShardKey) -> FabricResult<()>;
    /// The epoch that `host` drew at its start.
    async fn epoch(&self, host: HostId) -> FabricResult<[u8; 16]>;
}

// ---------------------------------------------------------------------------
// Holder
// ---------------------------------------------------------------------------

struct HeldShards {
    epoch: [u8; 16],
    /// Shard lengths by device and extent.
    lengths: BTreeMap<(SwapId, u64), u64>,
    last_contact: BootTime,
}

/// The shards that this host holds for other origins.
pub struct SwapShardHost {
    local: Arc<dyn CasLeaseStore>,
    held: AsyncMutex<BTreeMap<HostId, HeldShards>>,
    bytes: AtomicU64,
}

impl SwapShardHost {
    pub fn new(local: Arc<dyn CasLeaseStore>) -> Self {
        Self {
            local,
            held: AsyncMutex::default(),
            bytes: AtomicU64::new(0),
        }
    }

    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// The device that keeps the shards of one device of one origin, so that no origin can name the pages of another or of a VM of this host.
    fn device(origin: HostId, key: &SwapShardKey) -> SwapId {
        short_hash(
            b"fabric/swap-shard/v1",
            &[&origin.0, &key.origin_epoch, &key.swap_id],
        )
    }

    fn offset(extent: u64) -> FabricResult<u64> {
        extent
            .checked_mul(SWAP_EXTENT_BYTES)
            .ok_or_else(|| FabricError::InvalidState(format!("swap extent {extent} is out of range")))
    }

    /// Hold `shard` for `origin`, in place of the one it sent before. A new shard is refused while this host is `short_of_memory`.
    pub async fn put(
        &self,
        origin: HostId,
        shard: SwapShard,
        short_of_memory: bool,
    ) -> FabricResult<()> {
        let len = shard.data.len() as u64;
        if len == 0 || len > SWAP_EXTENT_BYTES || !len.is_multiple_of(CAS_CHUNK_BYTES as u64) {
            return Err(FabricError::InvalidState(format!("a swap shard cannot have {len} bytes")));
        }
        let offset = Self::offset(shard.key.extent)?;
        let mut held = self.held.lock().await;
        if held.get(&origin).is_some_and(|of| of.epoch != shard.key.origin_epoch) {
            self.forget(origin, &mut held).await?;
        }
        let slot = (shard.key.swap_id, shard.key.extent);
        let earlier = held.get(&origin).and_then(|of| of.lengths.get(&slot).copied());
        if earlier.is_none() && short_of_memory {
            return Err(FabricError::Denied("this host has no memory to spare for swap".into()));
        }
        let device = Self::device(origin, &shard.key);
        if let Some(earlier) = earlier {
            self.local.discard_swap_extent(device, offset, earlier).await?;
            self.bytes.fetch_sub(earlier, Ordering::Relaxed);
        }
        self.local.write_swap_extent(device, offset, &shard.data).await?;
        self.bytes.fetch_add(len, Ordering::Relaxed);
        let of = held.entry(origin).or_insert_with(|| HeldShards {
            epoch: shard.key.origin_epoch,
            lengths: BTreeMap::new(),
            last_contact: BootTime::now(),
        });
        of.lengths.insert(slot, len);
        of.last_contact = BootTime::now();
        Ok(())
    }

    pub async fn get(&self, origin: HostId, key: SwapShardKey) -> FabricResult<Vec<u8>> {
        let held = self.held.lock().await;
        let len = held
            .get(&origin)
            .filter(|of| of.epoch == key.origin_epoch)
            .and_then(|of| of.lengths.get(&(key.swap_id, key.extent)))
            .ok_or_else(|| FabricError::NotFound(format!("shard of swap extent {}", key.extent)))?;
        self.local
            .read_swap_extent(Self::device(origin, &key), Self::offset(key.extent)?, *len)
            .await
    }

    pub async fn discard(&self, origin: HostId, key: SwapShardKey) -> FabricResult<()> {
        let mut held = self.held.lock().await;
        let Some(of) = held.get_mut(&origin).filter(|of| of.epoch == key.origin_epoch) else {
            return Ok(());
        };
        if let Some(len) = of.lengths.remove(&(key.swap_id, key.extent)) {
            self.local
                .discard_swap_extent(Self::device(origin, &key), Self::offset(key.extent)?, len)
                .await?;
            self.bytes.fetch_sub(len, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Drop every shard of `origin`.
    pub async fn drop_origin(&self, origin: HostId) -> FabricResult<()> {
        let mut held = self.held.lock().await;
        self.forget(origin, &mut held).await
    }

    async fn forget(
        &self,
        origin: HostId,
        held: &mut BTreeMap<HostId, HeldShards>,
    ) -> FabricResult<()> {
        let Some(of) = held.remove(&origin) else {
            return Ok(());
        };
        for ((swap_id, extent), len) in of.lengths {
            let key = SwapShardKey { origin_epoch: of.epoch, swap_id, extent };
            self.local
                .discard_swap_extent(Self::device(origin, &key), Self::offset(extent)?, len)
                .await?;
            self.bytes.fetch_sub(len, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Drop the shards that no origin can ask for any more: those of an origin that started again, or that has not answered for `ORIGIN_GRACE_MS` at `now`.
    pub async fn drop_orphans<P: SwapPeers>(&self, peers: &P, now: BootTime) -> FabricResult<()> {
        let origins: Vec<(HostId, [u8; 16])> = {
            let held = self.held.lock().await;
            held.iter().map(|(host, of)| (*host, of.epoch)).collect()
        };
        for (origin, epoch) in origins {
            let answer = peers.epoch(origin).await;
            let mut held = self.held.lock().await;
            let Some(of) = held.get_mut(&origin).filter(|of| of.epoch == epoch) else {
                continue;
            };
            let orphaned = match answer {
                Ok(current) if current == epoch => {
                    of.last_contact = now;
                    false
                }
                Ok(_) => true,
                Err(_) => now.saturating_sub_ms(of.last_contact) >= ORIGIN_GRACE_MS,
            };
            if orphaned {
                self.forget(origin, &mut held).await?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Origin
// ---------------------------------------------------------------------------

/// How an extent is coded when `peers` can take a shard: the most data shards that leave two for parity, or one with fewer than four peers. `None` with fewer than two, because the memory of one peer cannot survive the loss of that peer.
fn layout(peers: usize) -> Option<(u8, u8)> {
    match peers {
        0 | 1 => None,
        2 => Some((1, 1)),
        3 => Some((2, 1)),
        4 | 5 => Some((2, 2)),
        6..=9 => Some((4, 2)),
        _ => Some((8, 2)),
    }
}

/// `peers` in the order in which they are asked to hold shards of an extent: random for every extent, so that the load spreads, and the same on every call.
pub fn rank_swap_holders(swap_id: SwapId, extent: u64, peers: &[HostId]) -> Vec<HostId> {
    let mut ranked: Vec<([u8; 16], HostId)> = peers
        .iter()
        .map(|host| {
            let parts: [&[u8]; 3] = [&swap_id, &extent.to_le_bytes(), &host.0];
            (short_hash(b"fabric/swap-holder/v1", &parts), *host)
        })
        .collect();
    ranked.sort_unstable();
    ranked.into_iter().map(|(_, host)| host).collect()
}

/// An extent as it lies on peers.
#[derive(Clone)]
struct Stripe {
    data_shards: u8,
    nonce: [u8; 12],
    tag: Vec<u8>,
    /// In shard order.
    shards: Vec<PlacedShard>,
}

#[derive(Clone, Copy)]
struct PlacedShard {
    holder: HostId,
    /// The BLAKE3 digest, which tells a stale or damaged shard from a good one. The tag of the whole extent cannot.
    digest: [u8; 32],
    /// The epoch of the holder when it took the shard. A holder that started again has lost it.
    holder_epoch: [u8; 16],
}

/// An extent is blank (neither resident nor striped, all zeros), dirty (resident only), clean (both) or remote (striped only).
#[derive(Default)]
struct Extent {
    /// The bytes are in the local store. If not, the local store has no page of the extent.
    resident: bool,
    stripe: Option<Stripe>,
    /// Different after every change of the bytes, and never the same for two states of one address, even if the extent was forgotten in between.
    version: u64,
    /// Peers that may have a shard which `stripe` does not name.
    garbage: BTreeSet<HostId>,
    /// One task at a time talks to holders about an extent, so that a discard cannot overtake the put after it.
    flushing: bool,
}

impl Extent {
    fn is_blank(&self) -> bool {
        !self.resident && self.stripe.is_none()
    }

    fn is_dirty(&self) -> bool {
        self.resident && self.stripe.is_none()
    }

    /// The shards on peers do not count any more.
    fn drop_stripe(&mut self) {
        if let Some(stripe) = self.stripe.take() {
            self.garbage.extend(stripe.shards.iter().map(|shard| shard.holder));
        }
    }
}

type Slot = Arc<AsyncMutex<Extent>>;
type SlotKey = (SwapId, u64);

/// When a peer last failed to answer after it had answered, and when it last failed.
#[derive(Clone, Copy)]
struct Silence {
    since: BootTime,
    latest: BootTime,
}

/// The swap devices of this host. The key lives as long as the process, so nothing on a peer can be read after a restart.
pub struct SwapTier {
    local: Arc<dyn CasLeaseStore>,
    cipher: ChaCha20Poly1305,
    epoch: [u8; 16],
    next_nonce: AtomicU64,
    next_version: AtomicU64,
    slots: Mutex<BTreeMap<SlotKey, Slot>>,
    resident: AtomicU64,
    silent: Mutex<BTreeMap<HostId, Silence>>,
    /// When a peer last refused a shard.
    refused: Mutex<BTreeMap<HostId, BootTime>>,
    /// The epoch that each holder last told.
    holder_epochs: Mutex<BTreeMap<HostId, [u8; 16]>>,
    short_of_memory: AtomicBool,
    /// What a VM with a shadow swaps out goes to peers only once the shadow has it.
    holds: Arc<OutputHolds>,
}

/// The part of `[offset, offset + len)` in each extent, as (extent, offset, length).
fn parts(offset: u64, len: u64) -> FabricResult<Vec<(u64, u64, u64)>> {
    swap_pages(offset, len)?;
    let end = offset + len;
    let mut out = Vec::new();
    let mut at = offset;
    while at < end {
        let extent = at / SWAP_EXTENT_BYTES;
        let stop = end.min((extent + 1).saturating_mul(SWAP_EXTENT_BYTES));
        out.push((extent, at, stop - at));
        at = stop;
    }
    Ok(out)
}

impl SwapTier {
    /// # Errors
    /// When the system has no random bytes for the key.
    pub(crate) fn new(local: Arc<dyn CasLeaseStore>, holds: Arc<OutputHolds>) -> FabricResult<Self> {
        Ok(Self {
            local,
            cipher: ChaCha20Poly1305::new(&Key::from(random_bytes::<32>()?)),
            epoch: random_bytes()?,
            next_nonce: AtomicU64::new(0),
            next_version: AtomicU64::new(1),
            slots: Mutex::default(),
            holds,
            resident: AtomicU64::new(0),
            silent: Mutex::default(),
            refused: Mutex::default(),
            holder_epochs: Mutex::default(),
            short_of_memory: AtomicBool::new(false),
        })
    }

    pub fn epoch(&self) -> [u8; 16] {
        self.epoch
    }

    /// Bytes of swap in the memory of this host for its own VMs.
    pub fn resident_bytes(&self) -> u64 {
        self.resident.load(Ordering::Relaxed) * SWAP_EXTENT_BYTES
    }

    pub fn is_short_of_memory(&self) -> bool {
        self.short_of_memory.load(Ordering::Relaxed)
    }

    /// Say whether this host is short of memory. While it is, extents leave its memory as soon as peers hold them, and new swap that no peer can take is refused.
    pub fn set_short_of_memory(&self, short: bool) {
        self.short_of_memory.store(short, Ordering::Relaxed);
    }

    fn slot(&self, key: SlotKey) -> Slot {
        Arc::clone(lock(&self.slots).entry(key).or_default())
    }

    fn known_slot(&self, key: SlotKey) -> Option<Slot> {
        lock(&self.slots).get(&key).cloned()
    }

    fn slots_of(&self, swap_id: SwapId) -> Vec<(u64, Slot)> {
        lock(&self.slots)
            .range((swap_id, 0)..=(swap_id, u64::MAX))
            .map(|((_, extent), slot)| (*extent, Arc::clone(slot)))
            .collect()
    }

    fn set_resident(&self, extent: &mut Extent, resident: bool) {
        if extent.resident != resident {
            extent.resident = resident;
            if resident {
                self.resident.fetch_add(1, Ordering::Relaxed);
            } else {
                self.resident.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    /// Record that the bytes of an extent changed.
    fn changed(&self, extent: &mut Extent) {
        extent.version = self.next_version.fetch_add(1, Ordering::Relaxed);
        extent.drop_stripe();
    }

    fn shard_key(&self, (swap_id, extent): SlotKey) -> SwapShardKey {
        SwapShardKey { origin_epoch: self.epoch, swap_id, extent }
    }

    // What peers answered.

    /// Make a peer that does not answer from now on one that has not for as long as [`LOST_MS`].
    #[cfg(test)]
    pub(crate) fn count_as_lost(&self, host: HostId) {
        let now = BootTime::now();
        let since = BootTime::from_millis(now.as_millis().saturating_sub(LOST_MS));
        lock(&self.silent).insert(host, Silence { since, latest: now });
    }

    fn heard_from(&self, host: HostId) {
        lock(&self.silent).remove(&host);
    }

    fn note<T>(&self, host: HostId, answer: &FabricResult<T>) {
        if is_silence(answer) {
            let now = BootTime::now();
            lock(&self.silent)
                .entry(host)
                .and_modify(|silence| silence.latest = now)
                .or_insert(Silence { since: now, latest: now });
        } else {
            self.heard_from(host);
        }
    }

    fn is_suspect(&self, host: HostId) -> bool {
        lock(&self.silent)
            .get(&host)
            .is_some_and(|silence| BootTime::now().saturating_sub_ms(silence.latest) < SUSPECT_MS)
    }

    fn refused_lately(&self, host: HostId) -> bool {
        lock(&self.refused)
            .get(&host)
            .is_some_and(|at| BootTime::now().saturating_sub_ms(*at) < SUSPECT_MS)
    }

    fn is_lost(&self, host: HostId, now: BootTime) -> bool {
        lock(&self.silent)
            .get(&host)
            .is_some_and(|silence| now.saturating_sub_ms(silence.since) >= LOST_MS)
    }

    async fn usable_peers<P: SwapPeers>(&self, peers: &P) -> Vec<HostId> {
        let mut usable = peers.peers().await;
        usable.retain(|host| !self.is_suspect(*host) && !self.refused_lately(*host));
        usable
    }

    // Encryption and coding.

    fn associated_data((swap_id, extent): SlotKey) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[..16].copy_from_slice(&swap_id);
        out[16..].copy_from_slice(&extent.to_le_bytes());
        out
    }

    /// Encrypt under a nonce that no other call returns, since the key and the counter live equally long. Returns the nonce, the ciphertext and the tag.
    fn seal(&self, key: SlotKey, plain: &[u8]) -> FabricResult<([u8; 12], Vec<u8>, Vec<u8>)> {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&self.next_nonce.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        let aad = Self::associated_data(key);
        let mut sealed = self
            .cipher
            .encrypt(&Nonce::from(nonce), Payload { msg: plain, aad: &aad })
            .map_err(|_| FabricError::InvalidState("encrypt swap extent".into()))?;
        let tag = sealed.split_off(plain.len());
        Ok((nonce, sealed, tag))
    }

    fn open(&self, key: SlotKey, stripe: &Stripe, mut sealed: Vec<u8>) -> FabricResult<Vec<u8>> {
        sealed.extend_from_slice(&stripe.tag);
        let aad = Self::associated_data(key);
        self.cipher
            .decrypt(&Nonce::from(stripe.nonce), Payload { msg: &sealed, aad: &aad })
            .map_err(|_| FabricError::Transport(format!("swap extent {} does not authenticate", key.1)))
    }

    /// Read an extent back from its holders: the data shards first, then as many others as are missing. The guest loses the memory if this fails, so a holder that does not answer is asked again until it counts as lost.
    async fn fetch<P: SwapPeers>(
        &self,
        peers: &P,
        key: SlotKey,
        stripe: &Stripe,
    ) -> FabricResult<Vec<u8>> {
        let wanted = usize::from(stripe.data_shards);
        let mut waiting: Vec<(u8, HostId, [u8; 32])> = (0u8..)
            .zip(&stripe.shards)
            .map(|(index, shard)| (index, shard.holder, shard.digest))
            .collect();
        waiting.sort_by_key(|(index, host, _)| (self.is_suspect(*host), *index));
        let mut silent = Vec::new();
        let mut good: Vec<(u8, Vec<u8>)> = Vec::new();
        while good.len() < wanted {
            if waiting.is_empty() {
                let now = BootTime::now();
                silent.retain(|(_, host, _)| !self.is_lost(*host, now));
                if !silent.is_empty() {
                    tokio::time::sleep(READ_RETRY).await;
                    waiting.append(&mut silent);
                }
            }
            let mut asked = JoinSet::new();
            let next = waiting.len().min(wanted - good.len());
            for (index, host, digest) in waiting.drain(..next) {
                let (peers, shard) = (peers.clone(), self.shard_key(key));
                asked.spawn(async move { (index, host, digest, peers.get(host, shard).await) });
            }
            if asked.is_empty() {
                return Err(FabricError::Transport(format!(
                    "swap extent {} is lost: {} of the {wanted} shards it needs are left",
                    key.1,
                    good.len()
                )));
            }
            while let Some(joined) = asked.join_next().await {
                let (index, host, digest, answer) =
                    joined.map_err(|e| FabricError::Transport(format!("join swap read: {e}")))?;
                self.note(host, &answer);
                if is_silence(&answer) {
                    silent.push((index, host, digest));
                } else if let Ok(bytes) = answer {
                    if *blake3::hash(&bytes).as_bytes() == digest {
                        good.push((index, bytes));
                    }
                }
            }
        }
        self.open(key, stripe, rs_decode_block(&good, stripe.data_shards, EXTENT_LEN)?)
    }

    /// Bring a remote extent back to the local store. It keeps its stripe, so it is clean.
    async fn fault_in<P: SwapPeers>(
        &self,
        peers: &P,
        key: SlotKey,
        extent: &mut Extent,
    ) -> FabricResult<()> {
        if extent.resident {
            return Ok(());
        }
        if let Some(stripe) = &extent.stripe {
            let bytes = self.fetch(peers, key, stripe).await?;
            self.local
                .write_swap_extent(key.0, key.1 * SWAP_EXTENT_BYTES, &bytes)
                .await?;
            self.set_resident(extent, true);
        }
        Ok(())
    }

    async fn evict(&self, key: SlotKey, extent: &mut Extent) -> FabricResult<()> {
        if extent.resident {
            self.local
                .discard_swap_extent(key.0, key.1 * SWAP_EXTENT_BYTES, SWAP_EXTENT_BYTES)
                .await?;
            self.set_resident(extent, false);
        }
        Ok(())
    }

    // Device operations.

    async fn write<P: SwapPeers>(
        &self,
        peers: &P,
        swap_id: SwapId,
        offset: u64,
        data: &[u8],
    ) -> FabricResult<()> {
        let mut rest = data;
        let parts = parts(offset, data.len() as u64)?;
        for (index, at, len) in parts {
            let (part, after) = rest.split_at(usize::try_from(len).map_err(|_| too_long(len))?);
            rest = after;
            let key = (swap_id, index);
            let short = self.is_short_of_memory();
            let slot = self.slot(key);
            {
                let mut extent = slot.lock().await;
                if short && !extent.resident && !self.peers_can_take_more(peers).await {
                    return Err(FabricError::Denied(
                        "no memory for swap on this host, and too few peers to take it".into(),
                    ));
                }
                if len < SWAP_EXTENT_BYTES {
                    self.fault_in(peers, key, &mut extent).await?;
                }
                self.local.write_swap_extent(swap_id, at, part).await?;
                self.set_resident(&mut extent, true);
                self.changed(&mut extent);
            }
            if short {
                self.flush_slot(peers, key, &slot).await?;
                self.evict_clean(key, &slot).await?;
            }
        }
        Ok(())
    }

    async fn peers_can_take_more<P: SwapPeers>(&self, peers: &P) -> bool {
        layout(self.usable_peers(peers).await.len()).is_some()
    }

    async fn read<P: SwapPeers>(
        &self,
        peers: &P,
        swap_id: SwapId,
        offset: u64,
        len: u64,
    ) -> FabricResult<Vec<u8>> {
        let mut out = Vec::new();
        for (index, at, len) in parts(offset, len)? {
            let key = (swap_id, index);
            if let Some(slot) = self.known_slot(key) {
                let mut extent = slot.lock().await;
                self.fault_in(peers, key, &mut extent).await?;
                out.extend(self.local.read_swap_extent(swap_id, at, len).await?);
            } else {
                out.resize(out.len() + usize::try_from(len).map_err(|_| too_long(len))?, 0);
            }
        }
        Ok(out)
    }

    async fn discard<P: SwapPeers>(
        &self,
        peers: &P,
        swap_id: SwapId,
        offset: u64,
        len: u64,
    ) -> FabricResult<()> {
        for (index, at, len) in parts(offset, len)? {
            let key = (swap_id, index);
            let Some(slot) = self.known_slot(key) else {
                continue;
            };
            let mut extent = slot.lock().await;
            if len == SWAP_EXTENT_BYTES {
                self.evict(key, &mut extent).await?;
            } else {
                self.fault_in(peers, key, &mut extent).await?;
                self.local.discard_swap_extent(swap_id, at, len).await?;
            }
            self.changed(&mut extent);
        }
        Ok(())
    }

    /// Whatever state an extent takes on from now on has this version or a higher one.
    pub(crate) fn next_version(&self) -> u64 {
        self.next_version.load(Ordering::Relaxed)
    }

    /// Discard a whole device, for a VM that is gone.
    pub async fn release(&self, swap_id: SwapId) -> FabricResult<()> {
        for (index, slot) in self.slots_of(swap_id) {
            let mut extent = slot.lock().await;
            self.evict((swap_id, index), &mut extent).await?;
            self.changed(&mut extent);
        }
        Ok(())
    }

    /// Extents that a device has in use, or has lately had.
    pub fn extent_count(&self, swap_id: SwapId) -> usize {
        self.slots_of(swap_id).len()
    }

    /// The extents of a device that changed since the versions in `sent`, which is brought up to date. An extent without bytes has become blank.
    pub async fn changes<P: SwapPeers>(
        &self,
        peers: &P,
        swap_id: SwapId,
        sent: &mut BTreeMap<u64, u64>,
        limit: usize,
    ) -> FabricResult<Vec<(u64, Option<Vec<u8>>)>> {
        let mut out = Vec::new();
        // Recorded once nothing can fail any more, because an extent that counts as sent is not reported again.
        let mut versions = Vec::new();
        for (index, slot) in self.slots_of(swap_id) {
            if out.len() == limit {
                break;
            }
            let mut extent = slot.lock().await;
            let earlier = sent.get(&index).copied();
            if earlier == Some(extent.version) || earlier.is_none() && extent.is_blank() {
                continue;
            }
            let bytes = if extent.is_blank() {
                None
            } else {
                let key = (swap_id, index);
                self.fault_in(peers, key, &mut extent).await?;
                let at = index * SWAP_EXTENT_BYTES;
                Some(self.local.read_swap_extent(swap_id, at, SWAP_EXTENT_BYTES).await?)
            };
            versions.push((index, extent.version));
            out.push((index, bytes));
        }
        sent.extend(versions);
        // An extent that was discarded and then forgotten has no slot left to say so.
        let forgotten: Vec<u64> = sent
            .keys()
            .copied()
            .filter(|index| self.known_slot((swap_id, *index)).is_none())
            .take(limit - out.len())
            .collect();
        for index in forgotten {
            sent.remove(&index);
            out.push((index, None));
        }
        Ok(out)
    }

    // Background work.

    /// Move extents to peers, tell holders about garbage, and free the memory of clean extents if this host is short of it. Returns the number of extents it worked on.
    pub async fn flush<P: SwapPeers>(self: &Arc<Self>, peers: &P) -> FabricResult<usize> {
        let can_place = layout(self.usable_peers(peers).await.len()).is_some();
        let mut work = Vec::new();
        let slots: Vec<(SlotKey, Slot)> =
            lock(&self.slots).iter().map(|(key, slot)| (*key, Arc::clone(slot))).collect();
        for (key, slot) in slots {
            // An extent in use is left for the next pass.
            let Ok(mut extent) = slot.try_lock() else {
                continue;
            };
            if extent.flushing {
                continue;
            }
            // Work that no peer would take now is left out, so that it cannot crowd out the rest.
            if extent.is_dirty() && can_place && self.holds.let_swap_leave(key.0, extent.version)
                || extent.garbage.iter().any(|host| !self.is_suspect(*host))
            {
                if work.len() < FLUSH_BATCH {
                    drop(extent);
                    work.push((key, slot));
                }
            } else if extent.resident && extent.stripe.is_some() && self.is_short_of_memory() {
                self.evict(key, &mut extent).await?;
            }
        }
        let count = work.len();
        let mut running = JoinSet::new();
        // Every task runs to its end even if another fails, because one that is cancelled leaves its extent marked as in transit.
        let mut outcome = Ok(());
        for (key, slot) in work {
            if running.len() == FLUSH_CONCURRENCY {
                outcome = outcome.and(joined(running.join_next().await));
            }
            let (tier, peers) = (Arc::clone(self), peers.clone());
            running.spawn(async move {
                tier.flush_slot(&peers, key, &slot).await?;
                tier.evict_clean(key, &slot).await
            });
        }
        while !running.is_empty() {
            outcome = outcome.and(joined(running.join_next().await));
        }
        self.drop_blank_slots();
        outcome.map(|()| count)
    }

    async fn evict_clean(&self, key: SlotKey, slot: &Slot) -> FabricResult<()> {
        let mut extent = slot.lock().await;
        if self.is_short_of_memory() && extent.stripe.is_some() {
            self.evict(key, &mut extent).await?;
        }
        Ok(())
    }

    /// Forget blank extents. Nobody else can have a slot whose only reference is in the map, or get one while the map is locked.
    fn drop_blank_slots(&self) {
        lock(&self.slots).retain(|_, slot| {
            let unused = Arc::strong_count(slot) == 1
                && slot
                    .try_lock()
                    .is_ok_and(|extent| extent.is_blank() && extent.garbage.is_empty());
            !unused
        });
    }

    /// Bring one extent up to date on peers. A failure to do so is not an error, because the bytes stay in the local store.
    async fn flush_slot<P: SwapPeers>(&self, peers: &P, key: SlotKey, slot: &Slot) -> FabricResult<()> {
        let (version, plain, garbage) = {
            let mut extent = slot.lock().await;
            if extent.flushing {
                return Ok(());
            }
            let plain = if extent.is_dirty() && self.holds.let_swap_leave(key.0, extent.version) {
                let at = key.1 * SWAP_EXTENT_BYTES;
                let bytes = self.local.read_swap_extent(key.0, at, SWAP_EXTENT_BYTES).await?;
                if bytes.iter().all(|byte| *byte == 0) {
                    self.evict(key, &mut extent).await?;
                    None
                } else {
                    Some(bytes)
                }
            } else {
                None
            };
            extent.flushing = true;
            (extent.version, plain, extent.garbage.clone())
        };

        let mut uncertain = self.discard_shards(peers, key, garbage.clone()).await;
        let stripe = match plain {
            Some(plain) => self.place(peers, key, &plain, &mut uncertain).await,
            None => Ok(None),
        };

        let mut extent = slot.lock().await;
        extent.flushing = false;
        extent.garbage.retain(|host| !garbage.contains(host));
        extent.garbage.extend(uncertain);
        if let Some(stripe) = stripe? {
            let holders = stripe.shards.iter().map(|shard| shard.holder);
            if extent.version == version {
                for host in holders {
                    extent.garbage.remove(&host);
                }
                extent.stripe = Some(stripe);
            } else {
                extent.garbage.extend(holders);
            }
        }
        Ok(())
    }

    /// Tell `holders` to drop their shard of an extent. Returns the peers that may still have it.
    async fn discard_shards<P: SwapPeers>(
        &self,
        peers: &P,
        key: SlotKey,
        holders: BTreeSet<HostId>,
    ) -> BTreeSet<HostId> {
        let known: BTreeSet<HostId> = peers.peers().await.into_iter().collect();
        let mut left = BTreeSet::new();
        // A host that is no peer any more refuses to be asked, and drops what it holds for this one.
        for host in holders.intersection(&known) {
            if self.is_suspect(*host) {
                left.insert(*host);
                continue;
            }
            let answer = peers.discard(*host, self.shard_key(key)).await;
            self.note(*host, &answer);
            if answer.is_err() {
                left.insert(*host);
            }
        }
        left
    }

    /// Encrypt and code an extent and put every shard on another peer, going on to further peers when some refuse. Returns `None` if too few took one, and adds to `uncertain` every peer that may have a shard which the result does not name.
    async fn place<P: SwapPeers>(
        &self,
        peers: &P,
        key: SlotKey,
        plain: &[u8],
        uncertain: &mut BTreeSet<HostId>,
    ) -> FabricResult<Option<Stripe>> {
        let mut candidates = rank_swap_holders(key.0, key.1, &self.usable_peers(peers).await);
        while let Some((data_shards, parity_shards)) = layout(candidates.len()) {
            let (nonce, sealed, tag) = self.seal(key, plain)?;
            let shards = rs_encode_block(&sealed, data_shards, parity_shards)?;
            let mut stripe = Stripe { data_shards, nonce, tag, shards: Vec::new() };
            let mut sending = JoinSet::new();
            for (data, host) in shards.into_iter().zip(&candidates) {
                stripe.shards.push(PlacedShard {
                    holder: *host,
                    digest: *blake3::hash(&data).as_bytes(),
                    holder_epoch: [0; 16],
                });
                let (peers, host) = (peers.clone(), *host);
                let shard = SwapShard { key: self.shard_key(key), data };
                sending.spawn(async move { (host, peers.put(host, shard).await) });
            }
            let mut failed = BTreeSet::new();
            while let Some(joined) = sending.join_next().await {
                let (host, answer) =
                    joined.map_err(|e| FabricError::Transport(format!("join swap write: {e}")))?;
                self.note(host, &answer);
                match answer {
                    Ok(epoch) => {
                        for shard in stripe.shards.iter_mut().filter(|shard| shard.holder == host) {
                            shard.holder_epoch = epoch;
                        }
                        lock(&self.holder_epochs).insert(host, epoch);
                    }
                    Err(_) => {
                        lock(&self.refused).insert(host, BootTime::now());
                        failed.insert(host);
                    }
                }
            }
            if failed.is_empty() {
                return Ok(Some(stripe));
            }
            uncertain.extend(stripe.shards.iter().map(|shard| shard.holder));
            candidates.retain(|host| !failed.contains(host));
        }
        Ok(None)
    }

    /// Ask every holder whether it is still there with the shards it took, and make extents dirty again that lost some of theirs, so that the next flush puts them on peers that are there. At most `FLUSH_BATCH` extents are read back in a call.
    pub async fn repair<P: SwapPeers>(&self, peers: &P) -> FabricResult<()> {
        let slots: Vec<(SlotKey, Slot)> =
            lock(&self.slots).iter().map(|(key, slot)| (*key, Arc::clone(slot))).collect();
        let mut holders = BTreeSet::new();
        for (_, slot) in &slots {
            if let Some(stripe) = &slot.lock().await.stripe {
                holders.extend(stripe.shards.iter().map(|shard| shard.holder));
            }
        }
        for host in holders {
            let answer = peers.epoch(host).await;
            self.note(host, &answer);
            if let Ok(epoch) = answer {
                lock(&self.holder_epochs).insert(host, epoch);
            }
        }
        // With no place for a new stripe, a damaged one is better than none.
        if layout(self.usable_peers(peers).await.len()).is_none() {
            return Ok(());
        }
        let now = BootTime::now();
        let known: BTreeSet<HostId> = peers.peers().await.into_iter().collect();
        let mut repaired = 0;
        for (key, slot) in slots {
            if repaired == FLUSH_BATCH {
                break;
            }
            let mut extent = slot.lock().await;
            let Some(stripe) = &extent.stripe else {
                continue;
            };
            let left = stripe
                .shards
                .iter()
                .filter(|shard| {
                    known.contains(&shard.holder)
                        && !self.is_lost(shard.holder, now)
                        && lock(&self.holder_epochs).get(&shard.holder) == Some(&shard.holder_epoch)
                })
                .count();
            // One with too few shards stays as it is: a silent holder may come back, and until then a read reports the loss.
            if left == stripe.shards.len()
                || !extent.resident && left < usize::from(stripe.data_shards)
            {
                continue;
            }
            if self.fault_in(peers, key, &mut extent).await.is_ok() {
                extent.drop_stripe();
                repaired += 1;
            }
        }
        Ok(())
    }
}

/// Whether a peer was not reached. A refusal is an answer.
fn is_silence<T>(answer: &FabricResult<T>) -> bool {
    !matches!(answer, Ok(_) | Err(FabricError::Denied(_) | FabricError::NotFound(_)))
}

fn too_long(len: u64) -> FabricError {
    FabricError::InvalidState(format!("swap range of {len} bytes"))
}

fn joined(result: Option<Result<FabricResult<()>, tokio::task::JoinError>>) -> FabricResult<()> {
    match result {
        Some(outcome) => {
            outcome.map_err(|e| FabricError::Transport(format!("join swap flush: {e}")))?
        }
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------

/// The store of this host with its swap operations spread over peers.
#[derive(Clone)]
pub struct SwapStore<P> {
    tier: Arc<SwapTier>,
    peers: P,
}

impl<P: SwapPeers> SwapStore<P> {
    pub fn new(tier: Arc<SwapTier>, peers: P) -> Self {
        Self { tier, peers }
    }
}

#[async_trait]
impl<P: SwapPeers> CasLeaseStore for SwapStore<P> {
    async fn fetch_range(&self, cas_root: Digest32, offset: u64, len: u64) -> FabricResult<Vec<u8>> {
        self.tier.local.fetch_range(cas_root, offset, len).await
    }

    async fn commit_extents_fenced(
        &self,
        lease: &LeaseRecord,
        writes: &[(u64, Vec<u8>)],
    ) -> FabricResult<ExtentCommitResult> {
        self.tier.local.commit_extents_fenced(lease, writes).await
    }

    async fn advance_fence(&self, lease_id: [u8; 16], next: FencingToken) -> FabricResult<FencingToken> {
        self.tier.local.advance_fence(lease_id, next).await
    }

    async fn snapshot_cow(&self, source_root: Digest32) -> FabricResult<Digest32> {
        self.tier.local.snapshot_cow(source_root).await
    }

    async fn reconcile_merkle(
        &self,
        base_root: Digest32,
        overlay_root: Digest32,
        include_globs: &[String],
        exclude_globs: &[String],
    ) -> FabricResult<ReconcileReport> {
        self.tier
            .local
            .reconcile_merkle(base_root, overlay_root, include_globs, exclude_globs)
            .await
    }

    async fn pin_cas_pack(&self, root: &ArtifactRoot, ttl_ms: u64) -> FabricResult<Digest32> {
        self.tier.local.pin_cas_pack(root, ttl_ms).await
    }

    async fn put_chunk(&self, data: &[u8]) -> FabricResult<Digest32> {
        self.tier.local.put_chunk(data).await
    }

    async fn get_chunk(&self, digest: Digest32) -> FabricResult<Vec<u8>> {
        self.tier.local.get_chunk(digest).await
    }

    async fn has_chunk(&self, digest: Digest32) -> FabricResult<bool> {
        self.tier.local.has_chunk(digest).await
    }

    async fn ingest_tree(&self, source: &Path) -> FabricResult<Digest32> {
        self.tier.local.ingest_tree(source).await
    }

    async fn materialise_tree(&self, root: Digest32, target: &Path) -> FabricResult<()> {
        self.tier.local.materialise_tree(root, target).await
    }

    async fn diff_trees(&self, base: Digest32, next: Digest32) -> FabricResult<TreeDiff> {
        self.tier.local.diff_trees(base, next).await
    }

    async fn latest_fsync_epoch(&self) -> FabricResult<u64> {
        self.tier.local.latest_fsync_epoch().await
    }

    async fn advance_fsync_epoch(&self) -> FabricResult<u64> {
        self.tier.local.advance_fsync_epoch().await
    }

    async fn write_swap_extent(&self, swap_id: SwapId, offset: u64, data: &[u8]) -> FabricResult<()> {
        self.tier.write(&self.peers, swap_id, offset, data).await
    }

    async fn read_swap_extent(&self, swap_id: SwapId, offset: u64, len: u64) -> FabricResult<Vec<u8>> {
        self.tier.read(&self.peers, swap_id, offset, len).await
    }

    async fn discard_swap_extent(&self, swap_id: SwapId, offset: u64, len: u64) -> FabricResult<()> {
        self.tier.discard(&self.peers, swap_id, offset, len).await
    }
}

#[cfg(test)]
mod tests {
    use cascade_leasefs::LocalCasLeaseStore;
    use fabric_schema::clock::LeaseTimingPolicy;
    use tokio::sync::{Notify, Semaphore};

    use super::*;

    const ORIGIN: HostId = HostId([0xee; 32]);
    const DEVICE: SwapId = [7; 16];

    struct Holder {
        shards: SwapShardHost,
        epoch: [u8; 16],
        down: bool,
        refuses: bool,
        damages: bool,
    }

    /// Holds back every put until the test opens it.
    struct PutGate {
        arrived: Notify,
        open: Semaphore,
    }

    /// Peers in this process that fail on demand.
    #[derive(Clone)]
    struct FakePeers {
        holders: Arc<AsyncMutex<BTreeMap<HostId, Holder>>>,
        gate: Option<Arc<PutGate>>,
    }

    fn store(dir: &tempfile::TempDir) -> Arc<dyn CasLeaseStore> {
        Arc::new(LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap())
    }

    fn host(number: usize) -> HostId {
        HostId([u8::try_from(number).unwrap(); 32])
    }

    impl FakePeers {
        fn new(dir: &tempfile::TempDir, count: usize) -> Self {
            let holders = (1..=count).map(|number| {
                let shards = SwapShardHost::new(store(dir));
                let holder =
                    Holder { shards, epoch: [1; 16], down: false, refuses: false, damages: false };
                (host(number), holder)
            });
            Self { holders: Arc::new(AsyncMutex::new(holders.collect())), gate: None }
        }

        async fn change(&self, host: HostId, change: impl FnOnce(&mut Holder)) {
            change(self.holders.lock().await.get_mut(&host).unwrap());
        }

        async fn held_bytes(&self) -> u64 {
            self.holders.lock().await.values().map(|holder| holder.shards.bytes()).sum()
        }
    }

    fn unreachable() -> FabricError {
        FabricError::Transport("the peer is down".into())
    }

    #[async_trait]
    impl SwapPeers for FakePeers {
        async fn peers(&self) -> Vec<HostId> {
            self.holders.lock().await.keys().copied().collect()
        }

        async fn put(&self, host: HostId, shard: SwapShard) -> FabricResult<[u8; 16]> {
            if let Some(gate) = &self.gate {
                gate.arrived.notify_one();
                gate.open.acquire().await.unwrap().forget();
            }
            let holders = self.holders.lock().await;
            let holder = &holders[&host];
            if holder.down {
                return Err(unreachable());
            }
            holder.shards.put(ORIGIN, shard, holder.refuses).await?;
            Ok(holder.epoch)
        }

        async fn get(&self, host: HostId, key: SwapShardKey) -> FabricResult<Vec<u8>> {
            let holders = self.holders.lock().await;
            let holder = &holders[&host];
            if holder.down {
                return Err(unreachable());
            }
            let mut bytes = holder.shards.get(ORIGIN, key).await?;
            if holder.damages {
                bytes[100] ^= 1;
            }
            Ok(bytes)
        }

        async fn discard(&self, host: HostId, key: SwapShardKey) -> FabricResult<()> {
            let holders = self.holders.lock().await;
            let holder = &holders[&host];
            if holder.down {
                return Err(unreachable());
            }
            holder.shards.discard(ORIGIN, key).await
        }

        async fn epoch(&self, host: HostId) -> FabricResult<[u8; 16]> {
            let holders = self.holders.lock().await;
            if holders[&host].down { Err(unreachable()) } else { Ok(holders[&host].epoch) }
        }
    }

    /// Bytes that differ at every page and never look like zeros.
    fn pattern(seed: u8, len: u64) -> Vec<u8> {
        (0..len).map(|at| seed ^ (at / 4096 + at % 251) as u8 | 1).collect()
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        holds: Arc<OutputHolds>,
        tier: Arc<SwapTier>,
        peers: FakePeers,
        swap: SwapStore<FakePeers>,
    }

    fn fixture(peer_count: usize) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let holds = Arc::new(OutputHolds::default());
        let tier = Arc::new(SwapTier::new(store(&dir), Arc::clone(&holds)).unwrap());
        let peers = FakePeers::new(&dir, peer_count);
        let swap = SwapStore::new(Arc::clone(&tier), peers.clone());
        Fixture { _dir: dir, holds, tier, peers, swap }
    }

    impl Fixture {
        /// Move everything to peers and free the memory of this host.
        async fn move_out(&self) {
            self.tier.set_short_of_memory(true);
            while self.tier.flush(&self.peers).await.unwrap() > 0 {}
            assert_eq!(self.tier.resident_bytes(), 0);
            self.tier.set_short_of_memory(false);
        }

        async fn holders_of(&self, extent: u64) -> Vec<HostId> {
            let slot = self.tier.known_slot((DEVICE, extent)).unwrap();
            let extent = slot.lock().await;
            extent.stripe.as_ref().unwrap().shards.iter().map(|shard| shard.holder).collect()
        }

        async fn read_extent(&self, extent: u64) -> FabricResult<Vec<u8>> {
            self.swap
                .read_swap_extent(DEVICE, extent * SWAP_EXTENT_BYTES, SWAP_EXTENT_BYTES)
                .await
        }
    }

    #[tokio::test]
    async fn swap_survives_the_loss_of_as_many_peers_as_it_has_parity_shards_and_no_more() {
        for count in [2, 3, 4, 5, 6, 9, 10, 12] {
            let (_, parity) = layout(count).unwrap();
            let f = fixture(count);
            let bytes = pattern(3, 3 * SWAP_EXTENT_BYTES);
            f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
            f.move_out().await;

            let holders = f.holders_of(1).await;
            for lost in &holders[..usize::from(parity)] {
                f.peers.change(*lost, |holder| holder.down = true).await;
            }
            let expected = &bytes[EXTENT_LEN..2 * EXTENT_LEN];
            assert!(f.read_extent(1).await.unwrap() == expected, "{count} peers, {parity} lost");

            f.move_out().await;
            for lost in f.holders_of(1).await.iter().take(usize::from(parity) + 1) {
                f.peers.change(*lost, |holder| holder.down = true).await;
                f.tier.count_as_lost(*lost);
            }
            assert!(f.read_extent(1).await.is_err(), "{count} peers, {parity} and one more lost");
        }
    }

    #[tokio::test]
    async fn a_read_waits_for_a_holder_that_is_silent_for_a_while() {
        let f = fixture(3);
        let bytes = pattern(3, SWAP_EXTENT_BYTES);
        f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
        f.move_out().await;
        for number in 1..=3 {
            f.peers.change(host(number), |holder| holder.down = true).await;
        }
        let back = async {
            while lock(&f.tier.silent).len() < 3 {
                tokio::task::yield_now().await;
            }
            for number in 1..=2 {
                f.peers.change(host(number), |holder| holder.down = false).await;
            }
        };
        let (read, ()) = tokio::join!(f.read_extent(0), back);
        assert!(read.unwrap() == bytes);
    }

    #[tokio::test]
    async fn one_peer_is_not_trusted_with_the_only_copy() {
        let f = fixture(1);
        let bytes = pattern(3, SWAP_EXTENT_BYTES);
        f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
        f.tier.set_short_of_memory(true);
        f.tier.flush(&f.peers).await.unwrap();
        assert_eq!(f.tier.resident_bytes(), SWAP_EXTENT_BYTES);
        assert_eq!(f.peers.held_bytes().await, 0);
        assert!(f.read_extent(0).await.unwrap() == bytes);
        // More of it would only take memory that this host does not have.
        let refused = f.swap.write_swap_extent(DEVICE, SWAP_EXTENT_BYTES, &bytes).await;
        assert!(matches!(refused, Err(FabricError::Denied(_))));
        // The extent that is here already can still change.
        f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
    }

    #[tokio::test]
    async fn a_holder_sees_no_guest_memory() {
        let f = fixture(4);
        let bytes = vec![0x5a; EXTENT_LEN];
        f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
        f.move_out().await;
        let key = f.tier.shard_key((DEVICE, 0));
        for holder in f.holders_of(0).await {
            let shard = f.peers.get(holder, key).await.unwrap();
            assert!(!shard.windows(8).any(|window| window == &bytes[..8]));
        }
    }

    #[tokio::test]
    async fn a_damaged_shard_counts_as_lost() {
        let f = fixture(4);
        let bytes = pattern(9, SWAP_EXTENT_BYTES);
        f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
        f.move_out().await;
        let holders = f.holders_of(0).await;
        for damaged in &holders[..2] {
            f.peers.change(*damaged, |holder| holder.damages = true).await;
        }
        assert!(f.read_extent(0).await.unwrap() == bytes);
        f.move_out().await;
        f.peers.change(holders[2], |holder| holder.damages = true).await;
        assert!(f.read_extent(0).await.is_err());
    }

    #[tokio::test]
    async fn devices_do_not_share_pages() {
        let f = fixture(4);
        let (one, other) = (swap_device_of_vm("aa"), swap_device_of_vm("bb"));
        f.swap.write_swap_extent(one, 0, &pattern(1, 4096)).await.unwrap();
        f.swap.write_swap_extent(other, 0, &pattern(2, 4096)).await.unwrap();
        f.move_out().await;
        assert!(f.swap.read_swap_extent(one, 0, 4096).await.unwrap() == pattern(1, 4096));
        assert!(f.swap.read_swap_extent(other, 0, 4096).await.unwrap() == pattern(2, 4096));
        f.tier.release(one).await.unwrap();
        assert!(f.swap.read_swap_extent(one, 0, 4096).await.unwrap() == [0; 4096]);
        assert!(f.swap.read_swap_extent(other, 0, 4096).await.unwrap() == pattern(2, 4096));
    }

    #[tokio::test]
    async fn a_page_written_to_a_remote_extent_leaves_its_other_pages_alone() {
        let f = fixture(4);
        let mut bytes = pattern(1, 2 * SWAP_EXTENT_BYTES);
        f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
        f.move_out().await;
        // Across the border of two extents.
        let at = EXTENT_LEN - 4096;
        bytes[at..at + 8192].copy_from_slice(&pattern(0x80, 8192));
        f.swap.write_swap_extent(DEVICE, at as u64, &bytes[at..at + 8192]).await.unwrap();
        f.move_out().await;
        let read = f.swap.read_swap_extent(DEVICE, 0, 2 * SWAP_EXTENT_BYTES).await.unwrap();
        assert!(read == bytes);
    }

    #[tokio::test]
    async fn a_discard_reads_as_zeros_and_frees_the_memory_of_holders() {
        let f = fixture(4);
        let bytes = pattern(1, 2 * SWAP_EXTENT_BYTES);
        f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
        f.move_out().await;
        assert!(f.peers.held_bytes().await > 0);
        f.swap.discard_swap_extent(DEVICE, 4096, SWAP_EXTENT_BYTES).await.unwrap();
        let read = f.swap.read_swap_extent(DEVICE, 0, 2 * SWAP_EXTENT_BYTES).await.unwrap();
        let mut expected = bytes;
        expected[4096..4096 + EXTENT_LEN].fill(0);
        assert!(read == expected);

        f.swap.discard_swap_extent(DEVICE, 0, 2 * SWAP_EXTENT_BYTES).await.unwrap();
        while f.tier.flush(&f.peers).await.unwrap() > 0 {}
        assert_eq!(f.peers.held_bytes().await, 0);
        assert!(lock(&f.tier.slots).is_empty());
    }

    #[tokio::test]
    async fn a_peer_that_refuses_is_passed_over() {
        let f = fixture(5);
        f.peers.change(host(1), |holder| holder.refuses = true).await;
        let bytes = pattern(1, 8 * SWAP_EXTENT_BYTES);
        f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
        f.move_out().await;
        for extent in 0..8 {
            assert!(!f.holders_of(extent).await.contains(&host(1)));
        }
        let read = f.swap.read_swap_extent(DEVICE, 0, 8 * SWAP_EXTENT_BYTES).await.unwrap();
        assert!(read == bytes);
    }

    #[tokio::test]
    async fn lost_shards_are_coded_again_on_other_peers() {
        let f = fixture(8);
        let bytes = pattern(1, SWAP_EXTENT_BYTES);
        f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
        f.move_out().await;
        // Two holders start again and have nothing any more.
        let first = f.holders_of(0).await;
        for restarted in &first[..2] {
            let dir = tempfile::tempdir().unwrap();
            let empty = SwapShardHost::new(store(&dir));
            let change = |holder: &mut Holder| {
                holder.shards = empty;
                holder.epoch = [2; 16];
            };
            f.peers.change(*restarted, change).await;
        }
        f.tier.repair(&f.peers).await.unwrap();
        f.move_out().await;
        // As many losses again as the extent can take.
        for lost in &f.holders_of(0).await[..2] {
            f.peers.change(*lost, |holder| holder.down = true).await;
        }
        assert!(f.read_extent(0).await.unwrap() == bytes);
    }

    #[tokio::test]
    async fn a_write_during_a_flush_wins() {
        let mut f = fixture(4);
        let gate = Arc::new(PutGate { arrived: Notify::new(), open: Semaphore::new(0) });
        f.peers.gate = Some(Arc::clone(&gate));
        f.swap.write_swap_extent(DEVICE, 0, &pattern(1, 4096)).await.unwrap();
        let (tier, peers) = (Arc::clone(&f.tier), f.peers.clone());
        let flush = tokio::spawn(async move { tier.flush(&peers).await });
        gate.arrived.notified().await;
        f.swap.write_swap_extent(DEVICE, 0, &pattern(2, 4096)).await.unwrap();
        gate.open.add_permits(1_000);
        flush.await.unwrap().unwrap();
        f.move_out().await;
        assert!(f.swap.read_swap_extent(DEVICE, 0, 4096).await.unwrap() == pattern(2, 4096));
    }

    #[tokio::test]
    async fn changes_report_every_new_state_once() {
        let f = fixture(4);
        let mut sent = BTreeMap::new();
        f.swap.write_swap_extent(DEVICE, 0, &pattern(1, 2 * SWAP_EXTENT_BYTES)).await.unwrap();
        f.move_out().await;
        let first = f.tier.changes(&f.peers, DEVICE, &mut sent, 1).await.unwrap();
        assert_eq!(first.len(), 1);
        let rest = f.tier.changes(&f.peers, DEVICE, &mut sent, 9).await.unwrap();
        assert_eq!(rest.iter().map(|(extent, _)| *extent).collect::<Vec<_>>(), [1]);
        assert!(f.tier.changes(&f.peers, DEVICE, &mut sent, 9).await.unwrap().is_empty());

        // Discarded and forgotten, then written again with other bytes.
        f.swap.discard_swap_extent(DEVICE, 0, 2 * SWAP_EXTENT_BYTES).await.unwrap();
        while f.tier.flush(&f.peers).await.unwrap() > 0 {}
        assert!(lock(&f.tier.slots).is_empty());
        let bytes = pattern(5, SWAP_EXTENT_BYTES);
        f.swap.write_swap_extent(DEVICE, 0, &bytes).await.unwrap();
        let changes = f.tier.changes(&f.peers, DEVICE, &mut sent, 9).await.unwrap();
        assert!(changes == [(0, Some(bytes)), (1, None)]);
        assert!(f.tier.changes(&f.peers, DEVICE, &mut sent, 9).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn swap_goes_to_peers_only_once_the_shadow_has_it() {
        let f = fixture(4);
        let device = swap_device_of_vm("aa");
        let hold = f.holds.of("aa");
        let flush_all = async || while f.tier.flush(&f.peers).await.unwrap() > 0 {};
        let first = pattern(1, SWAP_EXTENT_BYTES);
        f.swap.write_swap_extent(device, 0, &first).await.unwrap();
        hold.cover_swap(f.tier.next_version());
        hold.seal(2);
        let second = pattern(2, SWAP_EXTENT_BYTES);
        f.swap.write_swap_extent(device, SWAP_EXTENT_BYTES, &second).await.unwrap();
        flush_all().await;
        let before = f.peers.held_bytes().await;
        assert!(before > 0, "no session held the first extent");
        hold.commit_epoch_ack(2);
        flush_all().await;
        assert_eq!(f.peers.held_bytes().await, before, "epoch 2 was taken before the second was written");

        // A host that is short of memory keeps it as well.
        f.tier.set_short_of_memory(true);
        f.swap.write_swap_extent(device, SWAP_EXTENT_BYTES, &second).await.unwrap();
        assert_eq!(f.peers.held_bytes().await, before);
        assert!(f.swap.read_swap_extent(device, SWAP_EXTENT_BYTES, SWAP_EXTENT_BYTES).await.unwrap() == second);

        hold.cover_swap(f.tier.next_version());
        hold.seal(3);
        flush_all().await;
        assert_eq!(f.peers.held_bytes().await, before);
        hold.commit_epoch_ack(3);
        flush_all().await;
        assert_eq!(f.peers.held_bytes().await, 2 * before);
        assert_eq!(f.tier.resident_bytes(), 0);
        assert!(f.swap.read_swap_extent(device, 0, 2 * SWAP_EXTENT_BYTES).await.unwrap() == [first, second].concat());

        hold.drop_held();
        f.swap.write_swap_extent(device, 2 * SWAP_EXTENT_BYTES, &pattern(3, SWAP_EXTENT_BYTES)).await.unwrap();
        flush_all().await;
        assert_eq!(f.peers.held_bytes().await, 2 * before, "the shadow runs the VM");
    }

    fn shard(origin_epoch: [u8; 16], byte: u8) -> SwapShard {
        let key = SwapShardKey { origin_epoch, swap_id: DEVICE, extent: 0 };
        SwapShard { key, data: vec![byte; 4096] }
    }

    #[tokio::test]
    async fn a_holder_keeps_origins_apart_and_replaces_shards_when_short_of_memory() {
        let dir = tempfile::tempdir().unwrap();
        let holder = SwapShardHost::new(store(&dir));
        holder.put(host(1), shard([1; 16], 1), false).await.unwrap();
        let refused = holder.put(host(2), shard([1; 16], 2), true).await;
        assert!(matches!(refused, Err(FabricError::Denied(_))));
        holder.put(host(2), shard([1; 16], 2), false).await.unwrap();
        holder.put(host(1), shard([1; 16], 3), true).await.unwrap();
        let key = shard([1; 16], 0).key;
        assert!(holder.get(host(1), key).await.unwrap() == [3; 4096]);
        assert!(holder.get(host(2), key).await.unwrap() == [2; 4096]);
        assert_eq!(holder.bytes(), 2 * 4096);
        holder.drop_origin(host(1)).await.unwrap();
        assert!(matches!(holder.get(host(1), key).await, Err(FabricError::NotFound(_))));
        assert!(holder.get(host(2), key).await.unwrap() == [2; 4096]);
    }

    #[tokio::test]
    async fn a_holder_drops_the_shards_of_an_origin_that_restarted_or_stays_away() {
        let dir = tempfile::tempdir().unwrap();
        let holder = SwapShardHost::new(store(&dir));
        let origins = FakePeers::new(&dir, 3);
        for origin in 1..=3 {
            holder.put(host(origin), shard([1; 16], 1), false).await.unwrap();
        }
        origins.change(host(2), |origin| origin.epoch = [2; 16]).await;
        origins.change(host(3), |origin| origin.down = true).await;
        let now = BootTime::now();
        let key = shard([1; 16], 0).key;
        holder.drop_orphans(&origins, now).await.unwrap();
        assert!(holder.get(host(1), key).await.is_ok());
        assert!(holder.get(host(2), key).await.is_err());
        assert!(holder.get(host(3), key).await.is_ok());
        holder.drop_orphans(&origins, now.saturating_add_ms(ORIGIN_GRACE_MS + 1)).await.unwrap();
        assert!(holder.get(host(1), key).await.is_ok());
        assert!(holder.get(host(3), key).await.is_err());
        // A put under a new epoch replaces everything of the old one.
        holder.put(host(1), shard([9; 16], 4), false).await.unwrap();
        assert!(holder.get(host(1), key).await.is_err());
        assert_eq!(holder.bytes(), 4096);
    }
}
