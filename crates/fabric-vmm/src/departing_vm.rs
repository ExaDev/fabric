//! A VM that Cloud Hypervisor sends as to another one. The receiver is this process, so that it can take the VM where it likes.
//!
//! The memory of a VM that leaves comes in rounds while the VM runs, and each round after the first has the pages that KVM logged as written since the one before. For a VM that stays, the files that hold its memory come instead, before its configuration.
//!
//! The protocol is that of `vm-migration` in Cloud Hypervisor v55. The answer to each request lets the VMM go on. An error, or the end of the connection, gives the VM back to its VMM, which lets it run again.

use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use fabric_traits::{FabricError, FabricResult};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The size of a page, which is also the unit of the dirty log.
pub const PAGE_BYTES: usize = 4096;

/// The size of a request and of an answer.
const HEADER_BYTES: usize = 16;
/// The size of one entry in the table of a memory request.
const RANGE_BYTES: usize = 16;
/// More than the configuration and the state of any VM. A length beyond it is not one.
const DOCUMENT_LIMIT: u64 = 256 << 20;

const START: u16 = 1;
const CONFIG: u16 = 2;
const STATE: u16 = 3;
const MEMORY: u16 = 4;
const COMPLETE: u16 = 5;
const MEMORY_FILE: u16 = 7;
const COMPLETE_PAUSED: u16 = 8;

const OK: u16 = 1;

/// How many memory requests can follow the pause: the pages that were left, and those that taking the state has written.
const REQUESTS_IN_PAUSE: usize = 2;

/// The size of what comes with a file: the slot of its region.
const SLOT_BYTES: usize = size_of::<u32>();

/// The connection that the VMM opened.
#[async_trait]
pub trait Connection: AsyncRead + AsyncWrite + Send + Unpin {
    /// Fill `buffer`, which the other end sent in one piece together with a file.
    async fn read_with_file(&mut self, buffer: &mut [u8]) -> io::Result<File>;
}

#[cfg(unix)]
#[async_trait]
impl Connection for tokio::net::UnixStream {
    async fn read_with_file(&mut self, buffer: &mut [u8]) -> io::Result<File> {
        let stream = &*self;
        stream.async_io(tokio::io::Interest::READABLE, || receive_with_file(stream, buffer)).await
    }
}

#[cfg(unix)]
fn receive_with_file(stream: &tokio::net::UnixStream, buffer: &mut [u8]) -> io::Result<File> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

    #[cfg(target_os = "linux")]
    let flags = RecvFlags::CMSG_CLOEXEC;
    // Cloud Hypervisor runs on Linux only.
    #[cfg(not(target_os = "linux"))]
    let flags = RecvFlags::empty();
    let expected = buffer.len();
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = recvmsg(stream, &mut [io::IoSliceMut::new(buffer)], &mut control, flags)?.bytes;
    let file = control.drain().find_map(|message| match message {
        RecvAncillaryMessage::ScmRights(mut files) => files.next(),
        _ => None,
    });
    match file {
        Some(file) if received == expected => Ok(File::from(file)),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, format!("{received} of {expected} bytes with a file"))),
    }
}

/// Where the memory of a guest is in a snapshot of it: the regions follow each other in the order of their addresses, without the gaps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryLayout(Vec<Region>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
struct Region {
    slot: u32,
    gpa: u64,
    size: u64,
    virtio_mem: bool,
    /// Where the region starts in the file that holds it.
    file_offset: u64,
}

#[derive(Deserialize)]
struct MigrationConfig {
    vm_config: serde_json::Value,
    memory_manager_data: MemoryManagerData,
}

#[derive(Deserialize)]
struct MemoryManagerData {
    guest_ram_mappings: Vec<Region>,
}

impl MemoryLayout {
    fn new(mut regions: Vec<Region>) -> FabricResult<Self> {
        if regions.iter().any(|region| region.virtio_mem) {
            return Err(FabricError::Unsupported("a VM with hot-plugged memory cannot move while it runs".into()));
        }
        regions.sort_unstable_by_key(|region| region.gpa);
        Ok(Self(regions))
    }

    /// The number of the page at `gpa`, counted in the snapshot.
    fn page(&self, gpa: u64) -> Option<u64> {
        let mut before = 0;
        for region in &self.0 {
            if (region.gpa..region.gpa + region.size).contains(&gpa) {
                return Some((before + gpa - region.gpa) / PAGE_BYTES as u64);
            }
            before += region.size;
        }
        None
    }

    /// The files, by the slot of their region, with the number of the first page of each.
    fn files(&self, mut by_slot: Vec<(u32, File)>) -> FabricResult<Vec<(u64, File)>> {
        let mut files = Vec::new();
        let mut before = 0;
        for region in &self.0 {
            let at = by_slot.iter().position(|(slot, _)| *slot == region.slot);
            let (_, file) = by_slot.swap_remove(at.ok_or_else(|| unexpected("a region of memory without its file"))?);
            let size = file.metadata().map_err(gone)?.len();
            if region.file_offset != 0 || size != region.size {
                return Err(unexpected("a region of memory that is a part of a file"));
            }
            files.push((before / PAGE_BYTES as u64, file));
            before += region.size;
        }
        Ok(files)
    }

    /// The size of the snapshot.
    pub fn bytes(&self) -> u64 {
        self.0.iter().map(|region| region.size).sum()
    }
}

/// A page and its number in a snapshot.
pub type Page = (u64, Vec<u8>);

/// What the VMM sent, in this order: `Config`, any number of `Memory`, `State` and `Complete`. Each waits for [`DepartingVm::accept`].
#[derive(Debug)]
pub enum Sent {
    /// The `config.json` of a snapshot.
    Config(Vec<u8>),
    /// A round of memory, whose pages [`DepartingVm::pages`] reads.
    Memory,
    /// The `state.json` of a snapshot. The VM is paused, and all of its memory has been sent.
    State(Vec<u8>),
    /// Accepting this is the end of the VM here.
    Complete,
}

pub struct DepartingVm {
    connection: Box<dyn Connection>,
    layout: MemoryLayout,
    /// The files that came, by the slot of their region.
    files: Vec<(u32, File)>,
    /// What is still to be read of the ranges of the last round, by the address in the guest and the length.
    ranges: VecDeque<(u64, u64)>,
    /// When the last requests were accepted, oldest first.
    accepted: VecDeque<Instant>,
}

impl DepartingVm {
    /// The VM that the VMM at the other end of `connection` sends.
    pub fn new(connection: impl Connection + 'static) -> Self {
        Self {
            connection: Box::new(connection),
            layout: MemoryLayout(Vec::new()),
            files: Vec::new(),
            ranges: VecDeque::new(),
            accepted: VecDeque::new(),
        }
    }

    /// The memory of the VM, once its configuration is here.
    pub fn layout(&self) -> &MemoryLayout {
        &self.layout
    }

    /// The files that hold the memory of a VM that stays, each with the number of its first page, once the configuration is here.
    ///
    /// # Errors
    ///
    /// When they are not all of its memory.
    pub fn take_files(&mut self) -> FabricResult<Vec<(u64, File)>> {
        self.layout.files(std::mem::take(&mut self.files))
    }

    /// Wait for the next request.
    ///
    /// # Errors
    ///
    /// When the VMM gives up, or sends something that is not in the protocol.
    pub async fn next(&mut self) -> FabricResult<Sent> {
        loop {
            let mut header = [0; HEADER_BYTES];
            self.read(&mut header).await?;
            let [low, high, .., a, b, c, d, e, f, g, h] = header;
            let (command, length) = (u16::from_le_bytes([low, high]), u64::from_le_bytes([a, b, c, d, e, f, g, h]));
            match command {
                START => self.accept().await?,
                MEMORY_FILE => {
                    let mut slot = [0; SLOT_BYTES];
                    let file = self.connection.read_with_file(&mut slot).await.map_err(gone)?;
                    self.files.push((u32::from_le_bytes(slot), file));
                    self.accept().await?;
                }
                CONFIG => {
                    let document = self.document(length).await?;
                    let config: MigrationConfig =
                        serde_json::from_slice(&document).map_err(|e| unexpected(&format!("its configuration: {e}")))?;
                    self.layout = MemoryLayout::new(config.memory_manager_data.guest_ram_mappings)?;
                    return Ok(Sent::Config(config.vm_config.to_string().into_bytes()));
                }
                MEMORY => {
                    let table = self.document(length).await?;
                    let (ranges, []) = table.as_chunks::<RANGE_BYTES>() else {
                        return Err(unexpected("a table of memory with a part of an entry"));
                    };
                    self.ranges = ranges.iter().map(|range| (half(range, 0), half(range, 8))).collect();
                    return Ok(Sent::Memory);
                }
                STATE => return Ok(Sent::State(self.document(length).await?)),
                COMPLETE | COMPLETE_PAUSED => return Ok(Sent::Complete),
                other => return Err(unexpected(&format!("the request {other}"))),
            }
        }
    }

    /// The next pages of the round, at most `limit` of them. None at its end.
    ///
    /// # Errors
    ///
    /// Those of [`Self::next`].
    pub async fn pages(&mut self, limit: usize) -> FabricResult<Vec<Page>> {
        let mut pages = Vec::new();
        while pages.len() < limit {
            let Some((gpa, length)) = self.ranges.front_mut() else { break };
            let at = *gpa;
            *gpa += PAGE_BYTES as u64;
            let Some(left) = length.checked_sub(PAGE_BYTES as u64) else {
                return Err(unexpected("a part of a page"));
            };
            *length = left;
            if left == 0 {
                self.ranges.pop_front();
            }
            let number = self.layout.page(at).ok_or_else(|| unexpected("memory that is not of the guest"))?;
            let mut page = vec![0; PAGE_BYTES];
            self.read(&mut page).await?;
            pages.push((number, page));
        }
        Ok(pages)
    }

    /// Let the VMM go on.
    ///
    /// # Errors
    ///
    /// When it is gone.
    pub async fn accept(&mut self) -> FabricResult<()> {
        let mut answer = [0; HEADER_BYTES];
        answer[..2].copy_from_slice(&OK.to_le_bytes());
        self.connection.write_all(&answer).await.map_err(gone)?;
        self.accepted.push_back(Instant::now());
        if self.accepted.len() > REQUESTS_IN_PAUSE + 1 {
            self.accepted.pop_front();
        }
        Ok(())
    }

    /// After `State` came, for how long the VM has been paused at most. The VMM does not say when that was, only that few requests follow.
    pub fn paused_for(&self) -> Duration {
        self.accepted.front().map_or(Duration::ZERO, Instant::elapsed)
    }

    async fn document(&mut self, length: u64) -> FabricResult<Vec<u8>> {
        if length > DOCUMENT_LIMIT {
            return Err(unexpected(&format!("{length} bytes at once")));
        }
        let mut document = vec![0; length as usize];
        self.read(&mut document).await?;
        Ok(document)
    }

    async fn read(&mut self, buffer: &mut [u8]) -> FabricResult<()> {
        self.connection.read_exact(buffer).await.map(|_| ()).map_err(gone)
    }
}

/// The number in the 8 bytes of `range` from `start`.
fn half(range: &[u8; RANGE_BYTES], start: usize) -> u64 {
    range[start..start + 8].iter().rev().fold(0, |number, &byte| number << 8 | u64::from(byte))
}

fn gone(error: io::Error) -> FabricError {
    FabricError::Transport(format!("Cloud Hypervisor gave up sending the VM: {error}"))
}

fn unexpected(what: &str) -> FabricError {
    FabricError::InvalidState(format!("Cloud Hypervisor sent {what}"))
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::{Read, Seek, Write};
    use std::mem::MaybeUninit;
    use std::os::fd::AsFd;

    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg, sockopt};
    use tokio::net::UnixStream;

    use super::*;

    const PAGE: u64 = PAGE_BYTES as u64;

    /// A VMM that sends a VM with four pages of memory, two on each side of a gap.
    struct Vmm(UnixStream);

    impl Vmm {
        async fn send(&mut self, command: u16, length: u64, parts: &[&[u8]]) {
            let mut header = [0; HEADER_BYTES];
            header[..2].copy_from_slice(&command.to_le_bytes());
            header[8..].copy_from_slice(&length.to_le_bytes());
            for part in [&[&header[..]], parts].concat() {
                self.0.write_all(part).await.unwrap();
            }
        }

        async fn is_answered(&mut self) {
            let mut answer = [0; HEADER_BYTES];
            self.0.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer[..2], OK.to_le_bytes());
            assert_eq!(answer[2..], [0; HEADER_BYTES - 2]);
        }

        async fn send_config(&mut self, virtio_mem: bool) {
            let config = format!(
                r#"{{"vm_config":{{"cpus": 1}},"common_cpuid":[],"memory_manager_data":{{"next_slot":2,"guest_ram_mappings":[
                    {{"slot":1,"gpa":1048576,"size":8192,"zone_id":"mem0","virtio_mem":{virtio_mem},"file_offset":0}},
                    {{"slot":0,"gpa":0,"size":8192,"zone_id":"mem0","virtio_mem":false,"file_offset":0}}]}},"memory_mode":"Precopy"}}"#
            );
            self.send(CONFIG, config.len() as u64, &[config.as_bytes()]).await;
        }

        async fn send_file(&mut self, slot: u32, file: &File) {
            self.send(MEMORY_FILE, SLOT_BYTES as u64, &[]).await;
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            let files = [file.as_fd()];
            assert!(control.push(SendAncillaryMessage::ScmRights(&files)));
            let slot = slot.to_le_bytes();
            sendmsg(&self.0, &[io::IoSlice::new(&slot)], &mut control, SendFlags::empty()).unwrap();
        }

        async fn send_memory(&mut self, ranges: &[(u64, u64)], contents: &[u8]) {
            let table: Vec<u8> = ranges.iter().flat_map(|(gpa, length)| [gpa.to_le_bytes(), length.to_le_bytes()]).flatten().collect();
            let pages: Vec<u8> = contents.iter().flat_map(|&byte| [byte; PAGE_BYTES]).collect();
            self.send(MEMORY, table.len() as u64, &[&table, &pages]).await;
        }
    }

    fn vmm() -> (Vmm, DepartingVm) {
        let (vmm, here) = UnixStream::pair().unwrap();
        // What a test sends has to fit, because it reads only afterwards.
        for end in [&vmm, &here] {
            sockopt::set_socket_send_buffer_size(end, 16 * PAGE_BYTES).unwrap();
            sockopt::set_socket_recv_buffer_size(end, 16 * PAGE_BYTES).unwrap();
        }
        (Vmm(vmm), DepartingVm::new(here))
    }

    /// A file of `pages` pages that starts with `byte`.
    fn memory(pages: u64, byte: u8) -> File {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&[byte]).unwrap();
        file.set_len(pages * PAGE).unwrap();
        file
    }

    #[tokio::test]
    async fn the_files_of_a_vm_that_stays_are_in_the_order_of_its_snapshot() {
        let (mut vmm, mut vm) = vmm();
        vmm.send_file(1, &memory(2, 20)).await;
        vmm.send_file(0, &memory(2, 10)).await;
        vmm.send_config(false).await;
        assert!(matches!(vm.next().await.unwrap(), Sent::Config(_)));
        let first_bytes = vm.take_files().unwrap().into_iter().map(|(first_page, mut file)| {
            let mut byte = [0];
            file.rewind().unwrap();
            file.read_exact(&mut byte).unwrap();
            (first_page, byte[0])
        });
        assert_eq!(first_bytes.collect::<Vec<_>>(), [(0, 10), (2, 20)]);
        assert!(vm.take_files().unwrap_err().to_string().contains("without its file"));

        vmm.send_file(0, &memory(2, 10)).await;
        vmm.send_file(1, &memory(3, 20)).await;
        vmm.send_config(false).await;
        vm.next().await.unwrap();
        assert!(vm.take_files().unwrap_err().to_string().contains("part of a file"));
    }

    #[tokio::test]
    async fn a_vm_arrives_in_the_form_of_its_snapshot() {
        let (mut vmm, mut vm) = vmm();
        vmm.send(START, 0, &[]).await;
        vmm.send_config(false).await;
        let Sent::Config(config) = vm.next().await.unwrap() else { panic!("no configuration") };
        assert_eq!(config, br#"{"cpus":1}"#);
        assert_eq!(vm.layout().bytes(), 4 * PAGE);
        vm.accept().await.unwrap();
        vmm.is_answered().await;
        vmm.is_answered().await;

        vmm.send_memory(&[(0, PAGE), (1 << 20, 2 * PAGE)], &[1, 2, 3]).await;
        assert!(matches!(vm.next().await.unwrap(), Sent::Memory));
        let page = |number, contents| (number, vec![contents; PAGE_BYTES]);
        assert_eq!(vm.pages(2).await.unwrap(), [page(0, 1), page(2, 2)]);
        assert_eq!(vm.pages(2).await.unwrap(), [page(3, 3)]);
        assert!(vm.pages(2).await.unwrap().is_empty());
        vm.accept().await.unwrap();

        vmm.send(STATE, 2, &[b"{}"]).await;
        let Sent::State(state) = vm.next().await.unwrap() else { panic!("no state") };
        assert_eq!(state, b"{}");
        vmm.send(COMPLETE, 0, &[]).await;
        assert!(matches!(vm.next().await.unwrap(), Sent::Complete));
        drop(vmm);
        assert!(vm.next().await.unwrap_err().to_string().contains("gave up"));
    }

    #[tokio::test]
    async fn what_is_not_in_the_protocol_is_refused() {
        let (mut vmm, mut vm) = vmm();
        vmm.send_config(true).await;
        assert!(vm.next().await.unwrap_err().to_string().contains("hot-plugged"));

        for (ranges, why) in [([(1 << 19, PAGE)], "not of the guest"), ([(0, PAGE - 1)], "part of a page")] {
            let (mut vmm, mut vm) = self::vmm();
            vmm.send_config(false).await;
            vm.next().await.unwrap();
            vmm.send_memory(&ranges, &[1]).await;
            vm.next().await.unwrap();
            let refused = vm.pages(1).await.unwrap_err();
            assert!(refused.to_string().contains(why), "{refused}");
        }

        for (command, length, why) in [(6, 0, "request 6"), (MEMORY, 8, "entry"), (STATE, u64::MAX, "at once")] {
            let (mut vmm, mut vm) = self::vmm();
            vmm.send(command, length, &[&[0; 8]]).await;
            let refused = vm.next().await.unwrap_err();
            assert!(refused.to_string().contains(why), "{refused}");
        }
    }
}
