//! The snapshot of a VM in a `CasLeaseStore`.
//!
//! A store reads a file whole to put it into a tree, for which the memory and the disk of a guest are too large. So these go to the store piece by piece, and an index of the pieces stands for each in the tree. Pieces that an earlier snapshot had are there already, and pieces of zeros are left out.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

use fabric_schema::lease::Digest32;
use fabric_schema::runtime::CheckpointAbi;
use fabric_schema::tree::CAS_CHUNK_BYTES;
use fabric_traits::{CasLeaseStore, FabricError, FabricResult};
use minicbor::{Decode, Encode};

/// The file with the disk of the VM, in a snapshot that has one.
pub const DISK: &str = "disk";

/// The files of a snapshot that go to the store in pieces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// The file with the memory, which every snapshot has.
    pub memory: &'static str,
    /// The file with the memory that was plugged in, if the VMM writes one and any was.
    pub plugged_memory: Option<&'static str>,
}

impl Layout {
    /// The layout of the snapshots of `abi`, or `None` if they are not made of files of a VMM.
    pub fn of(abi: CheckpointAbi) -> Option<Self> {
        match abi {
            CheckpointAbi::KvmDirtyRam => Some(Self { memory: "memory-ranges", plugged_memory: None }),
            CheckpointAbi::UnifiedArm64Vmm => Some(Self { memory: "memory.raw", plugged_memory: Some("virtio-mem.bin") }),
            CheckpointAbi::None | CheckpointAbi::OpaqueCasDag => None,
        }
    }

    fn large(self) -> impl Iterator<Item = &'static str> {
        [self.memory, DISK].into_iter().chain(self.plugged_memory)
    }
}

/// The size of a piece, which is the most that a store takes at once.
pub const PIECE_BYTES: usize = CAS_CHUNK_BYTES;

#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct PieceIndex {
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
pub(crate) async fn ingest(cas: &dyn CasLeaseStore, snapshot: &Path, layout: Layout) -> FabricResult<Digest32> {
    // The tree is made of a directory that has an index where the snapshot has a large file.
    let tree = snapshot.join("tree");
    match fs::remove_dir_all(&tree) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(failed("remove an earlier tree")(e)),
        _ => fs::create_dir(&tree).map_err(failed("make room for a tree"))?,
    }
    for entry in fs::read_dir(snapshot).map_err(failed("list a snapshot"))? {
        let entry = entry.map_err(failed("list a snapshot"))?;
        if entry.path().is_file() && !layout.large().any(|large| entry.file_name() == large) {
            fs::copy(entry.path(), tree.join(entry.file_name())).map_err(failed("copy a part of a snapshot"))?;
        }
    }
    for name in layout.large() {
        let file = match File::open(snapshot.join(name)) {
            Err(e) if e.kind() == ErrorKind::NotFound && name != layout.memory => continue,
            opened => opened.map_err(failed("open a large file of a snapshot"))?,
        };
        fs::write(tree.join(index_of(name)), put_pieces(cas, file).await?).map_err(failed("write the index of a file"))?;
    }
    let root = cas.ingest_tree(&tree).await?;
    fs::remove_dir_all(&tree).map_err(failed("remove a tree"))?;
    Ok(root)
}

/// Turn the tree that was written to `dir` back into the snapshot that it was made of.
///
/// # Errors
///
/// When a piece of a large file is not in `cas`, or the snapshot cannot be written.
pub(crate) async fn complete(cas: &dyn CasLeaseStore, dir: &Path, layout: Layout) -> FabricResult<()> {
    for name in layout.large() {
        let index = match fs::read(dir.join(index_of(name))) {
            Err(e) if e.kind() == ErrorKind::NotFound && name != layout.memory => continue,
            read => read.map_err(failed("read the index of a file"))?,
        };
        let index = decode_index(&index)?;
        let mut file = File::create(dir.join(name)).map_err(failed("make a large file of a snapshot"))?;
        file.set_len(index.bytes).map_err(failed("make a large file of a snapshot"))?;
        for (number, piece) in (0u64..).zip(index.pieces) {
            let Some(digest) = piece else { continue };
            let contents = cas.get_chunk(digest).await?;
            file.seek(SeekFrom::Start(number * index.piece_bytes))
                .and_then(|_| file.write_all(&contents))
                .map_err(failed("write a large file of a snapshot"))?;
        }
        fs::remove_file(dir.join(index_of(name))).map_err(failed("remove the index of a file"))?;
    }
    Ok(())
}

/// Every chunk that a store has for the tree that it wrote to `dir`: those of the files, and the pieces that the indexes name.
///
/// # Errors
///
/// When a file cannot be read, or an index is damaged.
pub(crate) fn chunks_of(dir: &Path) -> FabricResult<BTreeSet<Digest32>> {
    let mut chunks = BTreeSet::new();
    for entry in fs::read_dir(dir).map_err(failed("list a snapshot"))? {
        let path = entry.map_err(failed("list a snapshot"))?.path();
        let contents = fs::read(&path).map_err(failed("read a part of a snapshot"))?;
        chunks.extend(contents.chunks(CAS_CHUNK_BYTES).map(|chunk| Digest32(*blake3::hash(chunk).as_bytes())));
        if path.extension().is_some_and(|extension| extension == INDEX) {
            chunks.extend(decode_index(&contents)?.pieces.into_iter().flatten());
        }
    }
    Ok(chunks)
}

/// The extension of what stands in a tree for a large file.
const INDEX: &str = "index";

/// What stands in a tree for the file `name` of a snapshot.
fn index_of(name: &str) -> String {
    format!("{name}.{INDEX}")
}

fn decode_index(index: &[u8]) -> FabricResult<PieceIndex> {
    minicbor::decode(index).map_err(|e| FabricError::InvalidState(format!("decode the index of a file: {e}")))
}

/// Put `file` into `cas` in pieces, and return their index.
async fn put_pieces(cas: &dyn CasLeaseStore, mut file: File) -> FabricResult<Vec<u8>> {
    let bytes = file.metadata().map_err(failed("look at a large file of a snapshot"))?.len();
    let mut pieces = Vec::new();
    let mut left = bytes;
    while left > 0 {
        let mut piece = vec![0; usize::try_from(left).map_or(PIECE_BYTES, |left| left.min(PIECE_BYTES))];
        file.read_exact(&mut piece).map_err(failed("read a large file of a snapshot"))?;
        left -= piece.len() as u64;
        pieces.push(if piece.iter().all(|&byte| byte == 0) { None } else { Some(cas.put_chunk(&piece).await?) });
    }
    minicbor::to_vec(PieceIndex { bytes, piece_bytes: PIECE_BYTES as u64, pieces })
        .map_err(|e| FabricError::InvalidState(format!("encode the index of a file: {e}")))
}

fn failed(what: &'static str) -> impl Fn(std::io::Error) -> FabricError {
    move |error| FabricError::Transport(format!("{what}: {error}"))
}
