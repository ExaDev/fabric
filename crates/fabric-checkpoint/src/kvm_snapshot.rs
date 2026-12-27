//! The snapshot of a `core.kvm` VM in a `CasLeaseStore`.
//!
//! A store reads a file whole to put it into a tree, for which the memory of a guest is too large. So the memory goes to the store piece by piece, and an index of the pieces stands for it in the tree. Pieces that an earlier snapshot had are there already, and pieces of zeros are left out.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

use fabric_schema::lease::Digest32;
use fabric_schema::tree::CAS_CHUNK_BYTES;
use fabric_traits::{CasLeaseStore, FabricError, FabricResult};
use minicbor::{Decode, Encode};

/// The file with the memory in a snapshot of Cloud Hypervisor.
const MEMORY: &str = "memory-ranges";
/// What stands for it in a tree.
const INDEX: &str = "memory-ranges.index";

/// The size of a piece, which is the most that a store takes at once.
pub const PIECE_BYTES: usize = CAS_CHUNK_BYTES;

#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct MemoryIndex {
    #[n(1)]
    bytes: u64,
    /// The size of every piece but the last.
    #[n(2)]
    piece_bytes: u64,
    /// The digest of each piece, and nothing for one of zeros.
    #[n(3)]
    pieces: Vec<Option<Digest32>>,
}

/// Put the snapshot in the directory `snapshot` into `cas`, and return the root of its tree.
///
/// # Errors
///
/// When the snapshot cannot be read or the store does not take it.
pub(crate) async fn ingest(cas: &dyn CasLeaseStore, snapshot: &Path) -> FabricResult<Digest32> {
    let mut memory = File::open(snapshot.join(MEMORY)).map_err(failed("open the memory of a snapshot"))?;
    let bytes = memory.metadata().map_err(failed("look at the memory of a snapshot"))?.len();
    let mut pieces = Vec::new();
    let mut left = bytes;
    while left > 0 {
        let mut piece = vec![0; usize::try_from(left).map_or(PIECE_BYTES, |left| left.min(PIECE_BYTES))];
        memory.read_exact(&mut piece).map_err(failed("read the memory of a snapshot"))?;
        left -= piece.len() as u64;
        pieces.push(if piece.iter().all(|&byte| byte == 0) { None } else { Some(cas.put_chunk(&piece).await?) });
    }
    let index = minicbor::to_vec(MemoryIndex { bytes, piece_bytes: PIECE_BYTES as u64, pieces })
        .map_err(|e| FabricError::InvalidState(format!("encode the index of a memory: {e}")))?;

    // The tree is made of a directory that has the index where the snapshot has the memory.
    let tree = snapshot.join("tree");
    match fs::remove_dir_all(&tree) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(failed("remove an earlier tree")(e)),
        _ => fs::create_dir(&tree).map_err(failed("make room for a tree"))?,
    }
    for entry in fs::read_dir(snapshot).map_err(failed("list a snapshot"))? {
        let entry = entry.map_err(failed("list a snapshot"))?;
        if entry.path().is_file() && entry.file_name() != MEMORY {
            fs::copy(entry.path(), tree.join(entry.file_name())).map_err(failed("copy a part of a snapshot"))?;
        }
    }
    fs::write(tree.join(INDEX), index).map_err(failed("write the index of a memory"))?;
    let root = cas.ingest_tree(&tree).await?;
    fs::remove_dir_all(&tree).map_err(failed("remove a tree"))?;
    Ok(root)
}

/// Turn the tree that was written to `dir` back into the snapshot that it was made of.
///
/// # Errors
///
/// When a piece of the memory is not in `cas`, or the snapshot cannot be written.
pub(crate) async fn complete(cas: &dyn CasLeaseStore, dir: &Path) -> FabricResult<()> {
    let index = fs::read(dir.join(INDEX)).map_err(failed("read the index of a memory"))?;
    let index: MemoryIndex =
        minicbor::decode(&index).map_err(|e| FabricError::InvalidState(format!("decode the index of a memory: {e}")))?;
    let mut memory = File::create(dir.join(MEMORY)).map_err(failed("make the memory of a snapshot"))?;
    memory.set_len(index.bytes).map_err(failed("make the memory of a snapshot"))?;
    for (number, piece) in (0u64..).zip(index.pieces) {
        let Some(digest) = piece else { continue };
        let contents = cas.get_chunk(digest).await?;
        memory
            .seek(SeekFrom::Start(number * index.piece_bytes))
            .and_then(|_| memory.write_all(&contents))
            .map_err(failed("write the memory of a snapshot"))?;
    }
    fs::remove_file(dir.join(INDEX)).map_err(failed("remove the index of a memory"))
}

fn failed(what: &'static str) -> impl Fn(std::io::Error) -> FabricError {
    move |error| FabricError::Transport(format!("{what}: {error}"))
}
