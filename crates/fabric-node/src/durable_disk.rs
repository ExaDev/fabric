//! Pure-Rust GF(256) Reed-Solomon `(k, m)` block erasure coding and fenced `DiskRootManifest`
//! storage for durable, zero-SPOF persistent VM rootfs disks.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

pub const DEFAULT_PARITY_K: u8 = 2;
pub const DEFAULT_PARITY_M: u8 = 2;
pub const MAX_CAS_BATCH_CHUNKS: usize = 64;

/// Maximum block size for durable erasure-coded VM disk chunks (`1 MiB`).
pub const DURABLE_BLOCK_SIZE: usize = 1024 * 1024;

/// Fenced quorum-committed manifest describing a persistent VM disk's BLAKE3 block list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct DiskRootManifest {
    #[n(0)]
    pub vm_name: String,
    #[n(1)]
    pub disk_size: u64,
    /// Number of the snapshot. Each one that changes the disk has a later number, by which a warm microVM knows which to show.
    #[n(2)]
    pub epoch: u64,
    #[n(3)]
    pub fencing_token: u64,
    #[n(4)]
    pub block_size: u32,
    #[n(5)]
    pub parity_k: u8,
    #[n(6)]
    pub parity_m: u8,
    #[n(7)]
    pub block_digests: Vec<Digest32>,
}

impl DiskRootManifest {
    /// Deterministic BLAKE3 digest identifying this manifest version.
    pub fn digest(&self) -> FabricResult<Digest32> {
        let raw = minicbor::to_vec(self)
            .map_err(|e| FabricError::InvalidState(format!("encode DiskRootManifest: {e}")))?;
        Ok(Digest32(*blake3::hash(&raw).as_bytes()))
    }

    /// Epoch and fencing token of the snapshot after this one.
    pub(crate) fn next_version(&self) -> (u64, u64) {
        (self.epoch.saturating_add(1), self.fencing_token.saturating_add(1))
    }
}

/// Wire payload storing one erasure-coded shard `(block_digest, shard_idx)` on a peer.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct DiskShardPayload {
    #[n(0)]
    pub block_digest: Digest32,
    #[n(1)]
    pub shard_index: u8,
    #[n(2)]
    pub orig_len: u32,
    #[n(3)]
    pub parity_k: u8,
    #[n(4)]
    pub parity_m: u8,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub data: Vec<u8>,
}

/// Wire request fetching one shard by `(block_digest, shard_index)`.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct DiskShardGetReq {
    #[n(0)]
    pub block_digest: Digest32,
    #[n(1)]
    pub shard_index: u8,
}

/// Batch CAS existence query (`CasHasChunks`).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct CasHasChunksReq {
    #[n(0)]
    pub digests: Vec<Digest32>,
}

/// Batch CAS existence response listing the subset of digests already stored on the peer.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct CasHasChunksResp {
    #[n(0)]
    pub present: Vec<Digest32>,
}

/// Single chunk entry in a batched CAS upload/download.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct CasChunkEntry {
    #[n(0)]
    pub digest: Digest32,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub data: Vec<u8>,
}

/// Batch CAS chunk upload (`CasPutChunkBatch`).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct CasPutChunkBatchReq {
    #[n(0)]
    pub entries: Vec<CasChunkEntry>,
}

/// Batch CAS chunk fetch (`CasGetChunkBatch`).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct CasGetChunkBatchReq {
    #[n(0)]
    pub digests: Vec<Digest32>,
}

/// Batch CAS chunk fetch response.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct CasGetChunkBatchResp {
    #[n(0)]
    pub entries: Vec<CasChunkEntry>,
}

// ---------------------------------------------------------------------------
// Pure-Rust GF(2^8) Reed-Solomon Erasure Coding (primitive polynomial 0x11d)
// ---------------------------------------------------------------------------

const GF_POLY: u16 = 0x11d;

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= (GF_POLY & 0xff) as u8;
        }
        b >>= 1;
        i += 1;
    }
    res
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> FabricResult<u8> {
    if a == 0 {
        return Err(FabricError::InvalidState("GF(256) division by zero".into()));
    }
    // a^254 = a^-1 in GF(2^8)
    Ok(gf_pow(a, 254))
}

/// Compute encoding matrix row for shard index `idx` (0..k are identity systematic rows;
/// k..k+m are Cauchy parity rows `1 / (x_i ^ y_j)` with disjoint `x_i = k + i`, `y_j = j`).
fn rs_matrix_row(idx: u8, k: usize) -> FabricResult<Vec<u8>> {
    let mut row = vec![0u8; k];
    if usize::from(idx) < k {
        row[usize::from(idx)] = 1;
        return Ok(row);
    }
    let p_row = idx; // distinct from all 0..k
    for (j, cell) in row.iter_mut().enumerate() {
        let denom = p_row ^ (j as u8);
        *cell = gf_inv(denom)?;
    }
    Ok(row)
}

/// Invert a square `k x k` matrix over `GF(2^8)` using Gauss-Jordan elimination.
fn gf_invert_matrix(mut mat: Vec<Vec<u8>>) -> FabricResult<Vec<Vec<u8>>> {
    let k = mat.len();
    let mut inv = vec![vec![0u8; k]; k];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }
    for col in 0..k {
        let Some(pivot) = (col..k).find(|&r| mat[r][col] != 0) else {
            return Err(FabricError::InvalidState("singular RS decode matrix".into()));
        };
        if pivot != col {
            mat.swap(pivot, col);
            inv.swap(pivot, col);
        }
        let diag_inv = gf_inv(mat[col][col])?;
        for c in 0..k {
            mat[col][c] = gf_mul(mat[col][c], diag_inv);
            inv[col][c] = gf_mul(inv[col][c], diag_inv);
        }
        for r in 0..k {
            if r == col {
                continue;
            }
            let factor = mat[r][col];
            if factor == 0 {
                continue;
            }
            for c in 0..k {
                let sub_m = gf_mul(factor, mat[col][c]);
                let sub_i = gf_mul(factor, inv[col][c]);
                mat[r][c] ^= sub_m;
                inv[r][c] ^= sub_i;
            }
        }
    }
    Ok(inv)
}

/// Split `block` into `k` data shards + `m` Cauchy Reed-Solomon parity shards of equal length.
pub fn rs_encode_block(block: &[u8], k: u8, m: u8) -> FabricResult<Vec<Vec<u8>>> {
    let ku = usize::from(k);
    let mu = usize::from(m);
    if ku == 0 || mu == 0 || ku + mu > 255 {
        return Err(FabricError::InvalidState(format!(
            "invalid RS parameters k={k} m={m}"
        )));
    }
    let shard_len = block.len().div_ceil(ku).max(1);
    let mut shards = Vec::with_capacity(ku + mu);
    for i in 0..ku {
        let mut s = vec![0u8; shard_len];
        let start = i * shard_len;
        if start < block.len() {
            let end = (start + shard_len).min(block.len());
            s[..end - start].copy_from_slice(&block[start..end]);
        }
        shards.push(s);
    }
    for p in 0..mu {
        let row = rs_matrix_row((ku + p) as u8, ku)?;
        let mut parity = vec![0u8; shard_len];
        for (j, &coeff) in row.iter().enumerate() {
            if coeff == 0 {
                continue;
            }
            let src = &shards[j];
            for (dst_b, &src_b) in parity.iter_mut().zip(src.iter()) {
                *dst_b ^= gf_mul(coeff, src_b);
            }
        }
        shards.push(parity);
    }
    Ok(shards)
}

/// Reconstruct the original `orig_len`-byte block from any `k` distinct `(shard_index, bytes)` pairs.
pub fn rs_decode_block(
    available: &[(u8, Vec<u8>)],
    k: u8,
    orig_len: usize,
) -> FabricResult<Vec<u8>> {
    let ku = usize::from(k);
    if ku == 0 || available.len() < ku {
        return Err(FabricError::NotFound(format!(
            "insufficient RS shards: need {k}, have {}",
            available.len()
        )));
    }
    let chosen = &available[..ku];
    let shard_len = chosen[0].1.len();
    for (_, s) in chosen {
        if s.len() != shard_len {
            return Err(FabricError::InvalidState("RS shard length mismatch".into()));
        }
    }

    // Fast path: all k systematic data shards present.
    let mut systematic = vec![None; ku];
    let mut all_data = true;
    for (idx, bytes) in chosen {
        if usize::from(*idx) < ku {
            systematic[usize::from(*idx)] = Some(bytes.as_slice());
        } else {
            all_data = false;
        }
    }
    if all_data && systematic.iter().all(Option::is_some) {
        let mut out = Vec::with_capacity(shard_len * ku);
        for s in systematic.into_iter().flatten() {
            out.extend_from_slice(s);
        }
        out.truncate(orig_len);
        return Ok(out);
    }

    let mut enc = Vec::with_capacity(ku);
    for (idx, _) in chosen {
        enc.push(rs_matrix_row(*idx, ku)?);
    }
    let inv = gf_invert_matrix(enc)?;
    let mut out = Vec::with_capacity(shard_len * ku);
    for inv_row in &inv {
        let mut data_shard = vec![0u8; shard_len];
        for (c, &coeff) in inv_row.iter().enumerate() {
            if coeff == 0 {
                continue;
            }
            let src = &chosen[c].1;
            for (dst_b, &src_b) in data_shard.iter_mut().zip(src.iter()) {
                *dst_b ^= gf_mul(coeff, src_b);
            }
        }
        out.extend_from_slice(&data_shard);
    }
    out.truncate(orig_len);
    Ok(out)
}

/// Local durable shard and fenced manifest store under `<state_dir>/cas/disk-{shards,roots}`.
#[derive(Debug, Clone)]
pub struct DurableDiskStore {
    shards_dir: PathBuf,
    roots_dir: PathBuf,
}

impl DurableDiskStore {
    pub fn open(state_dir: &Path) -> FabricResult<Self> {
        let shards_dir = state_dir.join("cas").join("disk-shards");
        let roots_dir = state_dir.join("cas").join("disk-roots");
        fs::create_dir_all(&shards_dir)
            .map_err(|e| FabricError::Transport(format!("create disk-shards dir: {e}")))?;
        fs::create_dir_all(&roots_dir)
            .map_err(|e| FabricError::Transport(format!("create disk-roots dir: {e}")))?;
        Ok(Self {
            shards_dir,
            roots_dir,
        })
    }

    fn shard_path(&self, block_digest: Digest32, shard_index: u8) -> PathBuf {
        let hex = hex_bytes(&block_digest.0);
        self.shards_dir.join(format!("{hex}-{shard_index}.shd"))
    }

    fn root_path(&self, vm_name: &str) -> PathBuf {
        let safe = blake3::hash(vm_name.as_bytes()).to_hex();
        self.roots_dir.join(format!("{safe}.cbor"))
    }

    pub fn put_shard(&self, shard: &DiskShardPayload) -> FabricResult<()> {
        let path = self.shard_path(shard.block_digest, shard.shard_index);
        if path.exists() {
            return Ok(());
        }
        let encoded = minicbor::to_vec(shard)
            .map_err(|e| FabricError::InvalidState(format!("encode DiskShardPayload: {e}")))?;
        write_atomic(&path, &encoded)
    }

    pub fn get_shard(&self, block_digest: Digest32, shard_index: u8) -> FabricResult<DiskShardPayload> {
        let path = self.shard_path(block_digest, shard_index);
        let raw = fs::read(&path).map_err(|e| {
            FabricError::NotFound(format!(
                "missing shard {}-{}: {e}",
                hex_bytes(&block_digest.0),
                shard_index
            ))
        })?;
        minicbor::decode(&raw)
            .map_err(|e| FabricError::InvalidState(format!("decode DiskShardPayload: {e}")))
    }

    pub fn has_shard(&self, block_digest: Digest32, shard_index: u8) -> bool {
        self.shard_path(block_digest, shard_index).is_file()
    }

    /// Commit `manifest` if its `(epoch, fencing_token)` is >= the currently persisted root.
    pub fn commit_root(&self, manifest: &DiskRootManifest) -> FabricResult<bool> {
        if let Some(existing) = self.get_root(&manifest.vm_name)? {
            if (manifest.epoch, manifest.fencing_token) < (existing.epoch, existing.fencing_token) {
                return Err(FabricError::StaleFence {
                    have: fabric_schema::lease::FencingToken::new(
                        existing.epoch,
                        existing.fencing_token,
                    ),
                    incoming: fabric_schema::lease::FencingToken::new(
                        manifest.epoch,
                        manifest.fencing_token,
                    ),
                });
            }
            if existing == *manifest {
                return Ok(false);
            }
        }
        let encoded = minicbor::to_vec(manifest)
            .map_err(|e| FabricError::InvalidState(format!("encode DiskRootManifest: {e}")))?;
        write_atomic(&self.root_path(&manifest.vm_name), &encoded)?;
        Ok(true)
    }

    pub fn get_root(&self, vm_name: &str) -> FabricResult<Option<DiskRootManifest>> {
        let path = self.root_path(vm_name);
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read(&path)
            .map_err(|e| FabricError::Transport(format!("read disk root: {e}")))?;
        let manifest: DiskRootManifest = minicbor::decode(&raw)
            .map_err(|e| FabricError::InvalidState(format!("decode DiskRootManifest: {e}")))?;
        Ok(Some(manifest))
    }
}

pub(crate) fn write_atomic(target: &Path, data: &[u8]) -> FabricResult<()> {
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = target.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| FabricError::Transport(format!("open {}: {e}", tmp.display())))?;
        if let Err(e) = f.write_all(data).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(FabricError::Transport(format!(
                "write/sync {}: {e}",
                tmp.display()
            )));
        }
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(FabricError::Transport(format!(
            "rename {}: {e}",
            target.display()
        )));
    }
    Ok(())
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0xf)] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rs_2_2_recovers_from_any_two_erased_shards() {
        let mut block = vec![0u8; 10_003];
        for (i, b) in block.iter_mut().enumerate() {
            *b = ((i * 37 + 13) & 0xff) as u8;
        }
        let shards = rs_encode_block(&block, 2, 2).unwrap();
        assert_eq!(shards.len(), 4);
        for i in 0..4usize {
            for j in (i + 1)..4usize {
                let avail = vec![(i as u8, shards[i].clone()), (j as u8, shards[j].clone())];
                let recovered = rs_decode_block(&avail, 2, block.len()).unwrap();
                assert_eq!(recovered, block, "failed for shards ({i}, {j})");
            }
        }
    }

    #[test]
    fn durable_disk_store_fences_stale_roots() {
        let dir = tempfile::tempdir().unwrap();
        let store = DurableDiskStore::open(dir.path()).unwrap();
        let manifest_1 = DiskRootManifest {
            vm_name: "default".into(),
            disk_size: 4096,
            epoch: 2,
            fencing_token: 5,
            block_size: DURABLE_BLOCK_SIZE as u32,
            parity_k: 2,
            parity_m: 2,
            block_digests: vec![Digest32([0xaa; 32])],
        };
        assert!(store.commit_root(&manifest_1).unwrap());
        let stale = DiskRootManifest {
            epoch: 2,
            fencing_token: 4,
            ..manifest_1.clone()
        };
        assert!(matches!(
            store.commit_root(&stale),
            Err(FabricError::StaleFence { .. })
        ));
    }
}
