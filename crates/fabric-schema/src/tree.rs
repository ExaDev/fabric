//! Content-addressed directory snapshots shared by every `CasLeaseStore`, so that two stores give the same directory the same root.

use crate::lease::Digest32;
use crate::SchemaError;
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Largest chunk a content-addressed store holds, and the unit files and swap extents are split into.
pub const CAS_CHUNK_BYTES: usize = 4096;

/// Regular file stored as ordered digests of its `CAS_CHUNK_BYTES` slices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct TreeFileEntry {
    #[n(1)]
    pub size_bytes: u64,
    #[n(2)]
    pub executable: bool,
    #[n(3)]
    pub file_digest: Digest32,
    #[n(4)]
    pub chunks: Vec<Digest32>,
}

/// Immutable directory snapshot: regular files by `/`-separated path relative to the snapshot root.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MerkleTree {
    #[n(1)]
    pub files: BTreeMap<String, TreeFileEntry>,
}

/// Paths that differ between two directory snapshots, each list in path order.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TreeDiff {
    pub added: Vec<String>,
    /// Files whose content or executable bit differs.
    pub modified: Vec<String>,
    pub removed: Vec<String>,
    /// Sum over the listed files of the larger of their two sizes.
    pub bytes_changed: u64,
}

impl MerkleTree {
    /// Canonical encoding, and the root under which every store keeps it.
    pub fn encode_with_root(&self) -> Result<(Vec<u8>, Digest32), SchemaError> {
        let cbor = minicbor::to_vec(self).map_err(|e| SchemaError::CborEncode(e.to_string()))?;
        let root = Digest32(*blake3::hash(&cbor).as_bytes());
        Ok((cbor, root))
    }

    /// Changes that lead from `self` to `next`, decided from metadata without reading a chunk.
    pub fn diff(&self, next: &Self) -> TreeDiff {
        let mut diff = TreeDiff::default();
        for (path, new) in &next.files {
            let old = self.files.get(path);
            let (list, bytes) = match old {
                None => (&mut diff.added, new.size_bytes),
                Some(old) if (old.file_digest, old.executable) != (new.file_digest, new.executable) => {
                    (&mut diff.modified, old.size_bytes.max(new.size_bytes))
                }
                Some(_) => continue,
            };
            list.push(path.clone());
            diff.bytes_changed = diff.bytes_changed.saturating_add(bytes);
        }
        for (path, old) in &self.files {
            if !next.files.contains_key(path) {
                diff.removed.push(path.clone());
                diff.bytes_changed = diff.bytes_changed.saturating_add(old.size_bytes);
            }
        }
        diff
    }
}
