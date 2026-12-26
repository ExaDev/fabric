//! FUSE server for the snapshots of a root file system, which are read-only.
//!
//! One thread answers every request, because the ext4 parser cannot leave the thread that made it. The numbers and structures are those of `include/uapi/linux/fuse.h`.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, ErrorKind, PipeReader, PipeWriter, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Weak};
use std::thread;

use async_trait::async_trait;
use ext4_view::{Ext4, Ext4Error, FileType, Metadata, PathBuf};
use fabric_traits::{FabricError, FabricResult};
use remexec::barrier::{FuseConnection, FuseNotify, SnapshotStore};
use remexec::peer::RootfsSnapshot;
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::mount::{MountFlags, mount as mount_call};

use super::{Image, open_image};

const ROOT_NODE: u64 = 1;

const LOOKUP: u32 = 1;
const FORGET: u32 = 2;
const GETATTR: u32 = 3;
const READLINK: u32 = 5;
const OPEN: u32 = 14;
const READ: u32 = 15;
const STATFS: u32 = 17;
const RELEASE: u32 = 18;
const INIT: u32 = 26;
const OPENDIR: u32 = 27;
const READDIR: u32 = 28;
const RELEASEDIR: u32 = 29;
const INTERRUPT: u32 = 36;
const DESTROY: u32 = 38;
const BATCH_FORGET: u32 = 42;

const PROTOCOL: [u32; 2] = [7, 31];
/// Several reads of a file at once, as read-ahead makes them.
const FUSE_ASYNC_READ: u32 = 1 << 0;
const FOPEN_KEEP_CACHE: u32 = 1 << 1;
/// Stands for an inode number in a directory that no lookup has given a number yet.
const UNKNOWN_INODE: u64 = 0xffff_ffff;

/// Nothing in a snapshot changes, and the barrier renews what a later one replaces.
const FOREVER_S: u64 = 365 * 24 * 3600;
const IN_HEADER: usize = 40;
/// Smallest length that the kernel accepts for a write. It sends none to a read-only mount.
const MAX_WRITE: u32 = 4096;
/// Smallest length that the kernel accepts for the buffer of a request (`FUSE_MIN_READ_BUFFER`).
const REQUEST_BUFFER: usize = 8192;
const BLOCK: u32 = 4096;

/// A snapshot to serve from now on, and where to say which nodes the kernel may have from the earlier one.
struct Switch {
    image: Image,
    done: SyncSender<io::Result<Vec<u64>>>,
}

/// Has the server go to another snapshot.
#[derive(Debug)]
pub(super) struct Switcher {
    switches: Sender<Switch>,
    /// Wakes the server up, which also waits for the kernel.
    wake: PipeWriter,
}

#[async_trait]
impl SnapshotStore for Switcher {
    async fn switch_to(&self, rootfs: &RootfsSnapshot) -> FabricResult<Vec<u64>> {
        let switch = || -> io::Result<Vec<u64>> {
            let (done, nodes) = sync_channel(1);
            let gone = || io::Error::other("the server of the root file system has ended");
            let image = open_image(rootfs.epoch)?;
            self.switches.send(Switch { image, done }).map_err(|_| gone())?;
            (&self.wake).write_all(&[0])?;
            nodes.recv().map_err(|_| gone())?
        };
        switch().map_err(|e| FabricError::Transport(format!("open epoch {}: {e}", rootfs.epoch)))
    }
}

/// Sends notifications to the kernel for as long as the server runs. A strong reference would keep the connection alive without a server, and every request would wait for an answer for ever.
#[derive(Debug)]
pub(super) struct Notifier(Weak<File>);

impl Notifier {
    fn connection(&self) -> io::Result<FuseConnection> {
        let device = self.0.upgrade().ok_or(ErrorKind::NotConnected)?;
        Ok(FuseConnection::new(device.try_clone()?))
    }
}

impl FuseNotify for Notifier {
    fn invalidate_inode(&self, inode: u64) -> io::Result<()> {
        self.connection()?.invalidate_inode(inode)
    }

    fn increment_epoch(&self) -> io::Result<()> {
        self.connection()?.increment_epoch()
    }
}

/// Mount `snapshot` at `dir` and serve it until nothing uses the mount.
pub(super) fn mount(dir: &Path, snapshot: &RootfsSnapshot) -> io::Result<(Switcher, Notifier)> {
    let image = open_image(snapshot.epoch)?;
    let (switches, next) = channel();
    let (woken, wake) = io::pipe()?;
    let (ready, started) = sync_channel(1);
    let dir = dir.to_path_buf();
    thread::Builder::new().name("rootfs".into()).spawn(move || {
        let start = || -> io::Result<_> {
            let tree = Tree::new(image)?;
            let flags = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK;
            let device = Arc::new(File::from(rustix::fs::open("/dev/fuse", flags, Mode::empty())?));
            // The kernel checks the permissions of users that are not root itself, as on any other root file system.
            let options = format!(
                "fd={},rootmode=40000,user_id=0,group_id=0,allow_other,default_permissions",
                device.as_raw_fd()
            );
            let options = CString::new(options)?;
            mount_call("fabric-rootfs", &dir, "fuse", MountFlags::RDONLY, Some(options.as_c_str()))?;
            Ok((tree, device))
        };
        match start() {
            Ok((tree, device)) => {
                let _ = ready.send(Ok(Notifier(Arc::downgrade(&device))));
                if let Err(e) = serve(tree, &device, woken, &next) {
                    eprintln!("the server of a root file system ended: {e}");
                }
            }
            Err(e) => {
                let _ = ready.send(Err(e));
            }
        }
    })?;
    let ended = |_| io::Error::other("the server of a root file system did not start");
    let notifier = started.recv().map_err(ended)??;
    Ok((Switcher { switches, wake }, notifier))
}

/// Answer the kernel until the file system is unmounted everywhere.
fn serve(
    mut tree: Tree,
    device: &File,
    woken: PipeReader,
    switches: &Receiver<Switch>,
) -> io::Result<()> {
    let mut woken = Some(woken);
    let mut request = vec![0; REQUEST_BUFFER];
    loop {
        let mut waiting = vec![PollFd::new(device, PollFlags::IN)];
        waiting.extend(woken.as_ref().map(|woken| PollFd::new(woken, PollFlags::IN)));
        match poll(&mut waiting, None) {
            Err(Errno::INTR) => continue,
            polled => polled?,
        };
        let is_woken = waiting.get(1).is_some_and(|woken| !woken.revents().is_empty());
        if let (true, Some(pipe)) = (is_woken, &mut woken) {
            if pipe.read(&mut [0])? == 0 {
                // Nobody can ask for another snapshot any more, but commands still use this one.
                woken = None;
            } else if let Ok(Switch { image, done }) = switches.recv() {
                let _ = done.send(tree.switch_to(image));
            }
            continue;
        }
        let length = match (&*device).read(&mut request) {
            Ok(length) => length,
            Err(error) => match Errno::from_io_error(&error) {
                Some(Errno::NODEV) => return Ok(()),
                // Whoever asked gave up while the request waited.
                Some(Errno::AGAIN | Errno::INTR | Errno::NOENT) => continue,
                _ => return Err(error),
            },
        };
        let request = Request::new(&request[..length])?;
        let Some(answer) = tree.answer(&request) else {
            continue;
        };
        let (error, body) = match answer {
            Ok(body) => (0, body),
            Err(errno) => (-errno.raw_os_error(), Vec::new()),
        };
        let mut message = u32::try_from(16 + body.len()).map_err(io::Error::other)?.to_ne_bytes().to_vec();
        message.extend(error.to_ne_bytes());
        message.extend(request.unique.to_ne_bytes());
        message.extend(body);
        match (&*device).write(&message) {
            Ok(_) => {}
            // Whoever asked gave up while the answer was made.
            Err(e) if Errno::from_io_error(&e) == Some(Errno::NOENT) => {}
            Err(e) => return Err(e),
        }
    }
}

struct Request<'a> {
    opcode: u32,
    unique: u64,
    node: u64,
    body: &'a [u8],
}

fn u32_at(bytes: &[u8], at: usize) -> io::Result<u32> {
    let field = bytes.get(at..).and_then(|rest| rest.first_chunk());
    Ok(u32::from_ne_bytes(*field.ok_or(ErrorKind::InvalidData)?))
}

fn u64_at(bytes: &[u8], at: usize) -> io::Result<u64> {
    let field = bytes.get(at..).and_then(|rest| rest.first_chunk());
    Ok(u64::from_ne_bytes(*field.ok_or(ErrorKind::InvalidData)?))
}

impl<'a> Request<'a> {
    fn new(bytes: &'a [u8]) -> io::Result<Self> {
        let body = bytes.get(IN_HEADER..).ok_or(ErrorKind::InvalidData)?;
        Ok(Self {
            opcode: u32_at(bytes, 4)?,
            unique: u64_at(bytes, 8)?,
            node: u64_at(bytes, 16)?,
            body,
        })
    }

    fn u32(&self, at: usize) -> io::Result<u32> {
        u32_at(self.body, at)
    }

    fn u64(&self, at: usize) -> io::Result<u64> {
        u64_at(self.body, at)
    }
}

/// Something that the kernel knows by a number.
struct Node {
    path: PathBuf,
    /// How often a lookup returned it and the kernel has not forgotten that.
    lookups: u64,
}

struct OpenFile {
    file: ext4_view::File,
    position: u64,
}

struct Entry {
    name: Vec<u8>,
    kind: FileType,
}

/// One snapshot, and what the kernel knows of it.
struct Tree {
    ext4: Ext4,
    /// Every node but the root by its number. No number is used twice.
    nodes: BTreeMap<u64, Node>,
    /// The number that a lookup of a path returns, for paths of this snapshot.
    numbers: BTreeMap<PathBuf, u64>,
    last_node: u64,
    files: BTreeMap<u64, OpenFile>,
    directories: BTreeMap<u64, Vec<Entry>>,
    last_handle: u64,
}

impl Tree {
    fn new(image: Image) -> io::Result<Self> {
        Ok(Self {
            ext4: Ext4::load(image)?,
            nodes: BTreeMap::new(),
            numbers: BTreeMap::new(),
            last_node: ROOT_NODE,
            files: BTreeMap::new(),
            directories: BTreeMap::new(),
            last_handle: 0,
        })
    }

    /// Answer from `image` from now on, and return the nodes that the kernel may have from the earlier snapshot. Whatever it looks up again gets a new number, as it may be another kind of file now.
    fn switch_to(&mut self, image: Image) -> io::Result<Vec<u64>> {
        self.ext4 = Ext4::load(image)?;
        self.numbers.clear();
        self.files.clear();
        self.directories.clear();
        Ok(std::iter::once(ROOT_NODE).chain(self.nodes.keys().copied()).collect())
    }

    /// The body of the answer to `request`, or `None` for a request that gets none.
    fn answer(&mut self, request: &Request) -> Option<Result<Vec<u8>, Errno>> {
        let answer = match request.opcode {
            FORGET => self.forget_one(request),
            BATCH_FORGET => self.forget_batch(request),
            // Every request is answered at once.
            INTERRUPT => Ok(()),
            _ => return Some(self.reply(request).map_err(|e| errno_of(&e))),
        };
        if let Err(e) = answer {
            eprintln!("a request of the kernel for a root file system: {e}");
        }
        None
    }

    fn reply(&mut self, request: &Request) -> io::Result<Vec<u8>> {
        match request.opcode {
            INIT => {
                let (major, readahead) = (request.u32(0)?, request.u32(8)?);
                if major != PROTOCOL[0] {
                    return Err(Errno::PROTO.into());
                }
                // Of `struct fuse_init_out`, the background limits and all after `max_write` stay at their defaults.
                let mut init = words(&[PROTOCOL[0], PROTOCOL[1], readahead, FUSE_ASYNC_READ, 0, MAX_WRITE]);
                init.resize(64, 0);
                Ok(init)
            }
            LOOKUP => self.look_up(request),
            GETATTR => {
                let metadata = self.ext4.symlink_metadata(&self.path(request.node)?)?;
                let mut answer = longs(&[FOREVER_S, 0]);
                answer.extend(attributes(request.node, &metadata));
                Ok(answer)
            }
            READLINK => Ok(self.ext4.read_link(&self.path(request.node)?)?.as_ref().to_vec()),
            OPEN => {
                let file = self.ext4.open(&self.path(request.node)?)?;
                let handle = self.next_handle();
                self.files.insert(handle, OpenFile { file, position: 0 });
                Ok(opened(handle))
            }
            READ => self.read(request),
            OPENDIR => {
                let entries = self.entries(&self.path(request.node)?)?;
                let handle = self.next_handle();
                self.directories.insert(handle, entries);
                Ok(opened(handle))
            }
            READDIR => self.read_directory(request),
            RELEASE => {
                self.files.remove(&request.u64(0)?);
                Ok(Vec::new())
            }
            RELEASEDIR => {
                self.directories.remove(&request.u64(0)?);
                Ok(Vec::new())
            }
            STATFS => {
                // `struct fuse_kstatfs`: the parser does not tell the numbers of blocks and files.
                let mut answer = longs(&[0; 5]);
                answer.extend(words(&[BLOCK, 255, BLOCK]));
                answer.resize(80, 0);
                Ok(answer)
            }
            DESTROY => Ok(Vec::new()),
            _ => Err(Errno::NOSYS.into()),
        }
    }

    fn path(&self, node: u64) -> io::Result<PathBuf> {
        if node == ROOT_NODE {
            return Ok(ext4_view::Path::ROOT.into());
        }
        Ok(self.nodes.get(&node).ok_or(Errno::STALE)?.path.clone())
    }

    fn next_handle(&mut self) -> u64 {
        self.last_handle += 1;
        self.last_handle
    }

    fn look_up(&mut self, request: &Request) -> io::Result<Vec<u8>> {
        let name = request.body.strip_suffix(b"\0").ok_or(ErrorKind::InvalidData)?;
        if name.len() > 255 {
            return Err(Errno::NAMETOOLONG.into());
        }
        let path = self.path(request.node)?.join(name);
        let metadata = match self.ext4.symlink_metadata(&path) {
            Ok(metadata) => metadata,
            // A node of zero has the kernel remember that there is no such name.
            Err(Ext4Error::NotFound) => {
                let mut entry = longs(&[0, 0, FOREVER_S]);
                entry.resize(128, 0);
                return Ok(entry);
            }
            Err(e) => return Err(e.into()),
        };
        let number = *self.numbers.entry(path.clone()).or_insert_with(|| {
            self.last_node += 1;
            self.nodes.insert(self.last_node, Node { path, lookups: 0 });
            self.last_node
        });
        if let Some(node) = self.nodes.get_mut(&number) {
            node.lookups += 1;
        }
        // `struct fuse_entry_out`: node, generation, and how long the name and the attributes hold.
        let mut entry = longs(&[number, 0, FOREVER_S, FOREVER_S, 0]);
        entry.extend(attributes(number, &metadata));
        Ok(entry)
    }

    fn forget_one(&mut self, request: &Request) -> io::Result<()> {
        self.forget(request.node, request.u64(0)?);
        Ok(())
    }

    fn forget_batch(&mut self, request: &Request) -> io::Result<()> {
        for one in 0..request.u32(0)? as usize {
            self.forget(request.u64(8 + 16 * one)?, request.u64(16 + 16 * one)?);
        }
        Ok(())
    }

    fn forget(&mut self, number: u64, lookups: u64) {
        let Some(node) = self.nodes.get_mut(&number) else {
            return;
        };
        node.lookups = node.lookups.saturating_sub(lookups);
        if node.lookups == 0 {
            if self.numbers.get(&node.path) == Some(&number) {
                self.numbers.remove(&node.path);
            }
            self.nodes.remove(&number);
        }
    }

    /// `struct fuse_read_in`: handle, offset and size.
    fn read(&mut self, request: &Request) -> io::Result<Vec<u8>> {
        let (handle, offset, size) = (request.u64(0)?, request.u64(8)?, request.u32(16)?);
        let open = match self.files.entry(handle) {
            std::collections::btree_map::Entry::Occupied(open) => open.into_mut(),
            // The file was opened in an earlier snapshot.
            std::collections::btree_map::Entry::Vacant(free) => {
                let node = self.nodes.get(&request.node).ok_or(Errno::STALE)?;
                free.insert(OpenFile { file: self.ext4.open(&node.path)?, position: 0 })
            }
        };
        // Going to another place walks the block list from its start.
        if open.position != offset {
            open.file.seek(SeekFrom::Start(offset))?;
            open.position = offset;
        }
        let mut content = Vec::new();
        (&mut open.file).take(u64::from(size)).read_to_end(&mut content)?;
        open.position += content.len() as u64;
        Ok(content)
    }

    fn entries(&self, directory: &PathBuf) -> io::Result<Vec<Entry>> {
        let mut entries = Vec::new();
        for entry in self.ext4.read_dir(directory)? {
            let entry = entry?;
            entries.push(Entry {
                name: entry.file_name().as_ref().to_vec(),
                kind: entry.file_type()?,
            });
        }
        Ok(entries)
    }

    /// As many entries as fit, each a `struct fuse_dirent` with the place of the next one.
    fn read_directory(&mut self, request: &Request) -> io::Result<Vec<u8>> {
        let (handle, offset, size) = (request.u64(0)?, request.u64(8)?, request.u32(16)?);
        if !self.directories.contains_key(&handle) {
            // The directory was opened in an earlier snapshot.
            let entries = self.entries(&self.path(request.node)?)?;
            self.directories.insert(handle, entries);
        }
        let entries = &self.directories[&handle];
        let mut listing = Vec::new();
        for (next, entry) in (1_u64..).zip(entries).skip(usize::try_from(offset).map_err(io::Error::other)?) {
            let length = (24 + entry.name.len()).next_multiple_of(8);
            if listing.len() + length > size as usize {
                break;
            }
            let end = listing.len() + length;
            listing.extend(longs(&[UNKNOWN_INODE, next]));
            listing.extend(words(&[entry.name.len() as u32, kind_bits(entry.kind) >> 12]));
            listing.extend(&entry.name);
            listing.resize(end, 0);
        }
        Ok(listing)
    }
}

/// The bytes of a structure whose fields are all of one width.
fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

fn longs(longs: &[u64]) -> Vec<u8> {
    longs.iter().flat_map(|long| long.to_ne_bytes()).collect()
}

/// `struct fuse_open_out`. The kernel keeps the content of a file, which does not change.
fn opened(handle: u64) -> Vec<u8> {
    let mut answer = longs(&[handle]);
    answer.extend(words(&[FOPEN_KEEP_CACHE, 0]));
    answer
}

const fn kind_bits(kind: FileType) -> u32 {
    match kind {
        FileType::Fifo => 0o010_000,
        FileType::CharacterDevice => 0o020_000,
        FileType::Directory => 0o040_000,
        FileType::BlockDevice => 0o060_000,
        FileType::Regular => 0o100_000,
        FileType::Symlink => 0o120_000,
        FileType::Socket => 0o140_000,
    }
}

/// `struct fuse_attr`. The parser does not tell the number of links, the time of the last change of the attributes, for which that of the content stands in, or the number of a device. An overlay takes a character device without a number for a deleted file, so there are none in a snapshot; commands get `/dev` from the guest.
fn attributes(node: u64, metadata: &Metadata) -> Vec<u8> {
    let size = metadata.len();
    let [accessed, modified] = [metadata.accessed(), metadata.modified()];
    let seconds = |time: ext4_view::Timestamp| time.seconds().cast_unsigned();
    let mut attributes = longs(&[
        node,
        size,
        size.div_ceil(512),
        seconds(accessed),
        seconds(modified),
        seconds(modified),
    ]);
    attributes.extend(words(&[
        accessed.nanoseconds(),
        modified.nanoseconds(),
        modified.nanoseconds(),
        kind_bits(metadata.file_type()) | u32::from(metadata.mode()),
        1,
        metadata.uid(),
        metadata.gid(),
        0,
        BLOCK,
        0,
    ]));
    attributes
}

fn errno_of(error: &io::Error) -> Errno {
    if let Some(errno) = Errno::from_io_error(error) {
        return errno;
    }
    match error.kind() {
        ErrorKind::NotFound => Errno::NOENT,
        ErrorKind::NotADirectory => Errno::NOTDIR,
        ErrorKind::IsADirectory => Errno::ISDIR,
        ErrorKind::PermissionDenied => Errno::ACCESS,
        ErrorKind::InvalidInput => Errno::INVAL,
        // Among them a host that stopped answering and a damaged disk.
        _ => Errno::IO,
    }
}
