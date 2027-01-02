//! The swap device of a guest: a sparse virtio-blk disk whose pages are in the `ephemeral-swap` class of the storage of the fleet.
//!
//! A guest swaps when it has no memory to give, so its kernel reaches this device without a process or a socket of its own. The device cannot make the guest wait either, because all devices of a VM answer one at a time: a thread takes the requests to the daemon, on a stream like the one that a guest opens with [`GuestFleetReq::SwapStream`].

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, OnceLock};
use std::thread::{self, Thread};

use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp, HOST_FLEET_VSOCK_PORT, SWAP_DISK_SERIAL};

use crate::core_vmm::memory::CoreVmmMemory;
use crate::core_vmm::virtio::{DescBuf, VirtQueue, VirtioDeviceBackend, chain_writable_len, write_chain_writable};
use crate::descriptors::{receive_with_descriptors, send_with_descriptors};

const SECTOR_BYTES: u64 = 512;
/// The storage takes whole pages.
const PAGE_BYTES: u64 = 4096;
/// The first and the last descriptor of a request are its header and its status. With these limits a chain has at most as many as [`VirtQueue::pop_chain`] takes, and a request no more bytes than the daemon does.
const MAX_SEGMENTS: u32 = 32;
const MAX_SEGMENT_BYTES: u32 = 64 * 1024;
const MAX_REQUEST_BYTES: u64 = MAX_SEGMENTS as u64 * MAX_SEGMENT_BYTES as u64;
/// More requests stay in the queue, where a snapshot finds them.
const MAX_IN_FLIGHT: usize = 32;

const F_SIZE_MAX: u64 = 1 << 1;
const F_SEG_MAX: u64 = 1 << 2;
const F_BLK_SIZE: u64 = 1 << 6;
const F_FLUSH: u64 = 1 << 9;
const F_DISCARD: u64 = 1 << 13;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const T_GET_ID: u32 = 8;
const T_DISCARD: u32 = 11;

const S_OK: u8 = 0;
const S_IOERR: u8 = 1;
const S_UNSUPP: u8 = 2;

/// The thread that looks after the devices of a VM, which a device wakes when it has something to tell the guest.
#[derive(Debug, Clone, Default)]
pub struct DeviceThread(Arc<OnceLock<Thread>>);

impl DeviceThread {
    /// Make the calling thread the one that is woken.
    pub fn register(&self) {
        // Set once, by the one thread of the VM.
        let _ = self.0.set(thread::current());
    }

    fn wake(&self) {
        if let Some(thread) = self.0.get() {
            thread.unpark();
        }
    }
}

/// Open streams to the daemon for the swap of the VM whose vsock path is `vsock`, for whoever holds the descriptor that this returns, until it is closed.
pub(super) fn serve(vsock: &Path) -> io::Result<OwnedFd> {
    let (asking, mut own) = UnixStream::pair()?;
    let mut service = OsString::from(vsock);
    service.push(format!("_{HOST_FLEET_VSOCK_PORT}"));
    thread::Builder::new().name("swap-streams".into()).spawn(move || {
        while own.read_exact(&mut [0]).is_ok() {
            let stream = open_stream(Path::new(&service));
            if let Err(e) = &stream {
                eprintln!("swap of the VM at {}: {e}", Path::new(&service).display());
            }
            let descriptors: Vec<_> = stream.iter().map(AsFd::as_fd).collect();
            if !matches!(send_with_descriptors(&own, &[0], &descriptors), Ok(1)) {
                return;
            }
            // The stream stays open here until it has come, because macOS shuts a socket down whose only descriptor is in a message when any process closes a Unix socket.
            if own.read_exact(&mut [0]).is_err() {
                return;
            }
        }
    })?;
    Ok(asking.into())
}

fn open_stream(service: &Path) -> io::Result<UnixStream> {
    let mut stream = UnixStream::connect(service)?;
    let request = minicbor::to_vec(GuestFleetReq::SwapStream).map_err(io::Error::other)?;
    stream.write_all(&u32::try_from(request.len()).map_err(io::Error::other)?.to_be_bytes())?;
    stream.write_all(&request)?;
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let mut answer = Vec::new();
    (&stream).take(u32::from_be_bytes(length).into()).read_to_end(&mut answer)?;
    match minicbor::decode(&answer).map_err(io::Error::other)? {
        GuestFleetResp::StreamReady => Ok(stream),
        GuestFleetResp::Error { message } => Err(io::Error::other(message)),
        other => Err(io::Error::other(format!("the answer to a request for a swap stream is {other:?}"))),
    }
}

/// The end of [`serve`] that the thread of a device asks, and the stream that it got.
struct Storage {
    streams: UnixStream,
    stream: Option<UnixStream>,
}

/// The operations of a swap stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamOp {
    Read = 0,
    Write = 1,
    Discard = 2,
}

impl Storage {
    /// Carry out `op` on `length` bytes at `offset`. A stream that broke is replaced once, since every operation can be repeated.
    fn call(&mut self, op: StreamOp, offset: u64, length: u32, data: &[u8]) -> io::Result<Vec<u8>> {
        if let Some(stream) = &mut self.stream {
            if let Ok(answer) = exchange(stream, op, offset, length, data) {
                return answer;
            }
        }
        self.stream = None;
        self.streams.write_all(&[0])?;
        let (answered, stream) = receive_with_descriptors(&self.streams, &mut [0])?;
        self.streams.write_all(&[0])?;
        let stream = stream.into_iter().next().filter(|_| answered == 1);
        let stream = self.stream.insert(stream.ok_or(io::ErrorKind::NotConnected)?.into());
        exchange(stream, op, offset, length, data)?
    }
}

/// The outer error is one of the stream, and the inner one that of the storage.
fn exchange(
    stream: &mut UnixStream,
    op: StreamOp,
    offset: u64,
    length: u32,
    data: &[u8],
) -> io::Result<io::Result<Vec<u8>>> {
    let mut request = Vec::with_capacity(13 + data.len());
    request.push(op as u8);
    request.extend_from_slice(&offset.to_le_bytes());
    request.extend_from_slice(&length.to_le_bytes());
    request.extend_from_slice(data);
    stream.write_all(&request)?;
    let mut header = [0; 5];
    stream.read_exact(&mut header)?;
    let [refused, l0, l1, l2, l3] = header;
    let answered = u32::from_le_bytes([l0, l1, l2, l3]);
    if refused != 0 {
        return Ok(Err(io::Error::other("the storage refused it")));
    }
    if answered != if op == StreamOp::Read { length } else { 0 } {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{op:?} of {length} bytes gave {answered}")));
    }
    let mut answer = vec![0; answered as usize];
    stream.read_exact(&mut answer)?;
    Ok(Ok(answer))
}

/// What the guest wants from the storage.
#[derive(Debug, PartialEq, Eq)]
enum Work {
    Read { offset: u64, length: u32 },
    Write { offset: u64, data: Vec<u8> },
    Discard(Vec<(u64, u32)>),
    /// A write that is answered is safe, and the guest waits for the answers to those before.
    Nothing,
}

impl Work {
    fn carry_out(self, storage: &mut Storage) -> io::Result<Vec<u8>> {
        match self {
            Self::Read { offset, length } => storage.call(StreamOp::Read, offset, length, &[]),
            Self::Write { offset, data } => {
                let length = u32::try_from(data.len()).map_err(io::Error::other)?;
                storage.call(StreamOp::Write, offset, length, &data)
            }
            Self::Discard(ranges) => {
                for (offset, length) in ranges {
                    storage.call(StreamOp::Discard, offset, length, &[])?;
                }
                Ok(Vec::new())
            }
            Self::Nothing => Ok(Vec::new()),
        }
    }
}

/// Which request of which life of the device. A driver that resets it takes its memory back, so what is under way then has nowhere to go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestId {
    life: u64,
    head: u16,
}

struct Done {
    id: RequestId,
    result: io::Result<Vec<u8>>,
}

/// See the module.
pub struct VirtioSwapDevice {
    capacity_bytes: u64,
    work: Sender<(RequestId, Work)>,
    done: Receiver<Done>,
    life: u64,
    /// The memory that waits for each answer, by the head of its chain.
    in_flight: BTreeMap<u16, Vec<DescBuf>>,
}

impl VirtioSwapDevice {
    /// A disk of `capacity_bytes`, whose storage is reached by the end `streams` of [`serve`]. `devices` is woken for each answer.
    ///
    /// # Errors
    ///
    /// If the capacity is not made of pages, or no thread can be started.
    pub fn new(capacity_bytes: u64, streams: OwnedFd, devices: DeviceThread) -> io::Result<Self> {
        if capacity_bytes == 0 || !capacity_bytes.is_multiple_of(PAGE_BYTES) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("a swap device of {capacity_bytes} bytes")));
        }
        let (work, requests) = mpsc::channel::<(RequestId, Work)>();
        let (answers, done) = mpsc::channel();
        let mut storage = Storage { streams: streams.into(), stream: None };
        thread::Builder::new().name("swap".into()).spawn(move || {
            for (id, work) in requests {
                let result = work.carry_out(&mut storage);
                if let Err(e) = &result {
                    eprintln!("core.vmm swap: {e}");
                }
                if answers.send(Done { id, result }).is_err() {
                    return;
                }
                devices.wake();
            }
        })?;
        Ok(Self { capacity_bytes, work, done, life: 0, in_flight: BTreeMap::new() })
    }

    /// Hand the requests that the guest has made to the thread. Returns whether one was answered at once.
    fn take_requests(&mut self, queue: &mut VirtQueue, mem: &CoreVmmMemory) -> bool {
        let mut answered = false;
        while self.in_flight.len() < MAX_IN_FLIGHT {
            let Some((head, chain)) = queue.pop_chain(mem) else { break };
            let status = match self.parse(&chain, mem) {
                Ok(work) => {
                    // Fails only if the thread is gone, which is an error for the guest.
                    match self.work.send((RequestId { life: self.life, head }, work)) {
                        Ok(()) => {
                            self.in_flight.insert(head, chain);
                            continue;
                        }
                        Err(_) => S_IOERR,
                    }
                }
                Err(status) => status,
            };
            let data = if status == S_OK { SWAP_DISK_SERIAL.as_bytes() } else { &[] };
            answer(queue, mem, head, &chain, data, status);
            answered = true;
        }
        answered
    }

    /// What the storage has to do for `chain`, or the status with which the device answers by itself.
    fn parse(&self, chain: &[DescBuf], mem: &CoreVmmMemory) -> Result<Work, u8> {
        let [header, data @ .., _status] = chain else {
            return Err(S_IOERR);
        };
        let mut fields = [0; 16];
        if header.is_write || header.len != 16 || mem.read_guest(header.addr, &mut fields).is_err() {
            return Err(S_IOERR);
        }
        let [t0, t1, t2, t3, _, _, _, _, sector @ ..] = fields;
        let kind = u32::from_le_bytes([t0, t1, t2, t3]);
        let sectors = |length: u64| self.range(u64::from_le_bytes(sector), length);
        match kind {
            T_IN => {
                let (offset, length) = sectors(data.iter().filter(|part| part.is_write).map(|part| u64::from(part.len)).sum())?;
                Ok(Work::Read { offset, length })
            }
            T_OUT => {
                let (offset, _) = sectors(data.iter().map(|part| u64::from(part.len)).sum())?;
                Ok(Work::Write { offset, data: read_parts(data, mem)? })
            }
            T_DISCARD => {
                if data.iter().map(|part| u64::from(part.len)).sum::<u64>() > PAGE_BYTES {
                    return Err(S_IOERR);
                }
                let ranges = read_parts(data, mem)?;
                // Each is a sector, a number of sectors and flags, of which none are for discarding.
                let ranges = ranges.as_chunks::<16>().0.iter().map(|&[s0, s1, s2, s3, s4, s5, s6, s7, n0, n1, n2, n3, ..]| {
                    let sector = u64::from_le_bytes([s0, s1, s2, s3, s4, s5, s6, s7]);
                    self.range(sector, u64::from(u32::from_le_bytes([n0, n1, n2, n3])) * SECTOR_BYTES)
                });
                Ok(Work::Discard(ranges.collect::<Result<_, _>>()?))
            }
            T_FLUSH => Ok(Work::Nothing),
            T_GET_ID => Err(S_OK),
            _ => Err(S_UNSUPP),
        }
    }

    /// The bytes at `sector`, if they are whole pages of this disk and no more than one request may have.
    fn range(&self, sector: u64, length: u64) -> Result<(u64, u32), u8> {
        let offset = sector.checked_mul(SECTOR_BYTES).ok_or(S_IOERR)?;
        let end = offset.checked_add(length).ok_or(S_IOERR)?;
        let whole = offset.is_multiple_of(PAGE_BYTES) && length.is_multiple_of(PAGE_BYTES);
        if !whole || length > MAX_REQUEST_BYTES || end > self.capacity_bytes {
            return Err(S_IOERR);
        }
        Ok((offset, u32::try_from(length).map_err(|_| S_IOERR)?))
    }

    /// Give the guest an answer of the storage. Returns whether the guest still waited for it.
    fn finish(&mut self, Done { id, result }: Done, queue: &mut VirtQueue, mem: &CoreVmmMemory) -> bool {
        if id.life != self.life {
            return false;
        }
        let Some(chain) = self.in_flight.remove(&id.head) else {
            return false;
        };
        match result {
            Ok(data) => answer(queue, mem, id.head, &chain, &data, S_OK),
            Err(_) => answer(queue, mem, id.head, &chain, &[], S_IOERR),
        }
        true
    }
}

/// Copy the parts of a request that its driver wrote. Their total length has been checked.
fn read_parts(parts: &[DescBuf], mem: &CoreVmmMemory) -> Result<Vec<u8>, u8> {
    let mut data = Vec::new();
    for part in parts {
        let start = data.len();
        data.resize(start + part.len as usize, 0);
        if part.is_write || mem.read_guest(part.addr, &mut data[start..]).is_err() {
            return Err(S_IOERR);
        }
    }
    Ok(data)
}

/// Complete the request `chain`, whose last byte is its status.
fn answer(queue: &mut VirtQueue, mem: &CoreVmmMemory, head: u16, chain: &[DescBuf], data: &[u8], status: u8) {
    let mut written = 0;
    if let Some((last, rest)) = chain.split_last() {
        let given = data.len().min(chain_writable_len(rest));
        let copied = write_chain_writable(mem, rest, &data[..given]);
        let status = if copied.is_ok() { status } else { S_IOERR };
        if last.is_write && mem.write_guest(last.addr, &[status]).is_ok() {
            written = copied.unwrap_or(0) + 1;
        }
    }
    queue.push_used(mem, head, written);
}

impl VirtioDeviceBackend for VirtioSwapDevice {
    fn device_id(&self) -> u32 {
        2
    }

    fn device_features(&self) -> u64 {
        F_SIZE_MAX | F_SEG_MAX | F_BLK_SIZE | F_FLUSH | F_DISCARD
    }

    fn queue_count(&self) -> usize {
        1
    }

    fn read_config(&self, off: u64, out: &mut [u8]) {
        const DISCARD_SECTORS: u32 = (MAX_REQUEST_BYTES / SECTOR_BYTES) as u32;
        const PAGE_SECTORS: u32 = (PAGE_BYTES / SECTOR_BYTES) as u32;
        let mut config = [0; 48];
        config[..8].copy_from_slice(&(self.capacity_bytes / SECTOR_BYTES).to_le_bytes());
        let fields = [
            (8, MAX_SEGMENT_BYTES),
            (12, MAX_SEGMENTS),
            (20, PAGE_BYTES as u32),
            (36, DISCARD_SECTORS),
            // The ranges of one request.
            (40, MAX_SEGMENTS),
            (44, PAGE_SECTORS),
        ];
        for (at, value) in fields {
            config[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (at, byte) in (off as usize..).zip(out) {
            *byte = config.get(at).copied().unwrap_or(0);
        }
    }

    fn handle_queue_notify(&mut self, queue_idx: usize, queues: &mut [VirtQueue], mem: &CoreVmmMemory) -> bool {
        queues.get_mut(queue_idx).is_some_and(|queue| self.take_requests(queue, mem))
    }

    fn poll_async(&mut self, queues: &mut [VirtQueue], mem: &CoreVmmMemory) -> bool {
        let Some(queue) = queues.first_mut() else {
            return false;
        };
        let mut answered = false;
        while let Ok(done) = self.done.try_recv() {
            answered |= self.finish(done, queue, mem);
        }
        // There may be room for requests that were left in the queue.
        self.take_requests(queue, mem) || answered
    }

    fn drain(&mut self, queues: &mut [VirtQueue], mem: &CoreVmmMemory) -> bool {
        let Some(queue) = queues.first_mut() else {
            return false;
        };
        let mut answered = false;
        while !self.in_flight.is_empty() {
            match self.done.recv() {
                Ok(done) => answered |= self.finish(done, queue, mem),
                // The thread is gone, and with it the answers.
                Err(_) => {
                    for (head, chain) in std::mem::take(&mut self.in_flight) {
                        answer(queue, mem, head, &chain, &[], S_IOERR);
                        answered = true;
                    }
                }
            }
        }
        answered
    }

    fn reset(&mut self, _mem: &CoreVmmMemory) {
        self.life += 1;
        self.in_flight.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::net::UnixListener;
    use std::sync::Mutex;

    use fabric_schema::arm64_state::CORE_VMM_RAM_BASE_GPA;

    const PAGE: usize = PAGE_BYTES as usize;
    const RAM: u64 = CORE_VMM_RAM_BASE_GPA;
    const DESCRIPTORS: u64 = RAM;
    const AVAILABLE: u64 = RAM + 0x4000;
    const USED: u64 = RAM + 0x5000;
    const HEADERS: u64 = RAM + 0x6000;
    const STATUS: u64 = RAM + 0x7000;
    const DATA: u64 = RAM + 0x10_000;
    /// Not a status.
    const NO_STATUS: u8 = 0xff;

    type Pages = Arc<Mutex<BTreeMap<u64, Vec<u8>>>>;

    /// A daemon that keeps the swap of one VM. Each stream serves `lives` requests and then breaks, before it answers the next.
    fn daemon(vsock: &Path, lives: usize) -> Pages {
        let mut service = OsString::from(vsock);
        service.push(format!("_{HOST_FLEET_VSOCK_PORT}"));
        let listener = UnixListener::bind(service).unwrap();
        let pages = Pages::default();
        let kept = Arc::clone(&pages);
        thread::spawn(move || {
            for stream in listener.incoming() {
                // Ends with the stream.
                let _ = serve_requests(stream.unwrap(), &kept, lives);
            }
        });
        pages
    }

    fn serve_requests(mut stream: UnixStream, pages: &Pages, lives: usize) -> io::Result<()> {
        let mut length = [0; 4];
        stream.read_exact(&mut length)?;
        let mut request = vec![0; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut request)?;
        assert!(matches!(minicbor::decode(&request).unwrap(), GuestFleetReq::SwapStream));
        let ready = minicbor::to_vec(GuestFleetResp::StreamReady).unwrap();
        stream.write_all(&(ready.len() as u32).to_be_bytes())?;
        stream.write_all(&ready)?;
        for served in 0.. {
            let mut header = [0; 13];
            stream.read_exact(&mut header)?;
            let offset = u64::from_le_bytes(*header[1..].first_chunk().unwrap());
            let length = u32::from_le_bytes(*header[9..].first_chunk().unwrap());
            assert!(offset % PAGE_BYTES == 0 && u64::from(length) % PAGE_BYTES == 0);
            let mut data = vec![0; if header[0] == 1 { length as usize } else { 0 }];
            stream.read_exact(&mut data)?;
            if served == lives {
                break;
            }
            let mut pages = pages.lock().unwrap();
            let mut answer = Vec::new();
            for (index, at) in (offset..offset + u64::from(length)).step_by(PAGE).enumerate() {
                match header[0] {
                    0 => answer.extend(pages.get(&at).cloned().unwrap_or(vec![0; PAGE])),
                    1 => drop(pages.insert(at, data[index * PAGE..][..PAGE].to_vec())),
                    _ => drop(pages.remove(&at)),
                }
            }
            stream.write_all(&[0])?;
            stream.write_all(&(answer.len() as u32).to_le_bytes())?;
            stream.write_all(&answer)?;
        }
        Ok(())
    }

    /// The driver in the kernel of a guest.
    struct Driver {
        device: VirtioSwapDevice,
        queue: VirtQueue,
        mem: Arc<CoreVmmMemory>,
        made: u16,
    }

    impl Driver {
        fn new(vsock: &Path) -> Self {
            let streams = serve(vsock).unwrap();
            let device = VirtioSwapDevice::new(1 << 30, streams, DeviceThread::default()).unwrap();
            let (mem, queue) = (CoreVmmMemory::new_mock(4 << 20), Self::queue());
            Self { device, queue, mem, made: 0 }
        }

        fn queue() -> VirtQueue {
            VirtQueue {
                size: 256,
                ready: true,
                desc_table: DESCRIPTORS,
                avail_ring: AVAILABLE,
                used_ring: USED,
                ..VirtQueue::default()
            }
        }

        /// Make a request whose data is `parts` of memory, and return its number.
        fn request(&mut self, kind: u32, sector: u64, parts: &[(u64, u32)]) -> u16 {
            let number = self.made;
            let (header, status) = (HEADERS + 16 * u64::from(number), STATUS + u64::from(number));
            self.mem.write_u32(header, kind).unwrap();
            self.mem.write_u64(header + 8, sector).unwrap();
            self.mem.write_guest(status, &[NO_STATUS]).unwrap();
            let data_flags = if matches!(kind, T_IN | T_GET_ID) { 3 } else { 1 };
            let data = parts.iter().map(|&(addr, len)| (addr, len, data_flags));
            let chain: Vec<_> = [(header, 16, 1)].into_iter().chain(data).chain([(status, 1, 2)]).collect();
            let head = number * 8;
            for (index, (addr, len, flags)) in (head..).zip(chain) {
                let at = DESCRIPTORS + 16 * u64::from(index);
                self.mem.write_u64(at, addr).unwrap();
                self.mem.write_u32(at + 8, len).unwrap();
                self.mem.write_u16(at + 12, flags).unwrap();
                self.mem.write_u16(at + 14, index + 1).unwrap();
            }
            self.mem.write_u16(AVAILABLE + 4 + 2 * u64::from(number), head).unwrap();
            self.made += 1;
            self.mem.write_u16(AVAILABLE + 2, self.made).unwrap();
            number
        }

        fn notify(&mut self) -> bool {
            self.device.handle_queue_notify(0, std::slice::from_mut(&mut self.queue), &self.mem)
        }

        fn drain(&mut self) -> bool {
            self.device.drain(std::slice::from_mut(&mut self.queue), &self.mem)
        }

        fn status(&self, request: u16) -> u8 {
            self.mem.read_u8(STATUS + u64::from(request)).unwrap()
        }

        fn answered(&self) -> u16 {
            self.mem.read_u16(USED + 2).unwrap()
        }

        /// Make a request, wait for its answer and return its status.
        fn ask(&mut self, kind: u32, sector: u64, parts: &[(u64, u32)]) -> u8 {
            let request = self.request(kind, sector, parts);
            self.notify();
            self.drain();
            self.status(request)
        }

        fn page(&self, addr: u64) -> Vec<u8> {
            let mut page = vec![0; PAGE];
            self.mem.read_guest(addr, &mut page).unwrap();
            page
        }
    }

    const PAGE_LEN: u32 = PAGE as u32;

    #[test]
    fn the_pages_of_a_guest_are_in_the_storage_and_come_back() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("vsock");
        let pages = daemon(&vsock, usize::MAX);
        let mut driver = Driver::new(&vsock);
        for (page, fill) in [(0, 1), (1, 2)] {
            driver.mem.write_guest(DATA + page * PAGE_BYTES, &[fill; PAGE]).unwrap();
        }
        // Two pages that are apart in memory, side by side on the disk.
        let (first, second, back) = (DATA, DATA + PAGE_BYTES, DATA + 4 * PAGE_BYTES);
        assert_eq!(driver.ask(T_OUT, 16, &[(second, PAGE_LEN), (first, PAGE_LEN)]), S_OK);
        assert_eq!(*pages.lock().unwrap(), BTreeMap::from([(8192, vec![2; PAGE]), (12_288, vec![1; PAGE])]));
        assert_eq!(driver.ask(T_IN, 24, &[(back, PAGE_LEN)]), S_OK);
        assert_eq!(driver.page(back), [1; PAGE]);

        assert_eq!(driver.ask(T_FLUSH, 0, &[]), S_OK);
        let range = DATA + 8 * PAGE_BYTES;
        driver.mem.write_u64(range, 24).unwrap();
        driver.mem.write_u32(range + 8, 8).unwrap();
        driver.mem.write_u32(range + 12, 0).unwrap();
        assert_eq!(driver.ask(T_DISCARD, 0, &[(range, 16)]), S_OK);
        assert_eq!(*pages.lock().unwrap(), BTreeMap::from([(8192, vec![2; PAGE])]));
        assert_eq!(driver.ask(T_IN, 24, &[(back, PAGE_LEN)]), S_OK);
        assert_eq!(driver.page(back), [0; PAGE]);

        assert_eq!(driver.ask(T_GET_ID, 0, &[(back, 20)]), S_OK);
        assert!(driver.page(back).starts_with(SWAP_DISK_SERIAL.as_bytes()));
        assert_eq!(driver.answered(), driver.made);
    }

    #[test]
    fn a_request_for_what_is_no_page_of_the_disk_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("vsock");
        let pages = daemon(&vsock, usize::MAX);
        let mut driver = Driver::new(&vsock);
        let page = (DATA, PAGE_LEN);
        let end = (1 << 30) / SECTOR_BYTES;
        for (kind, sector, part) in [
            (T_OUT, 1, page),
            (T_OUT, 0, (DATA, 512)),
            (T_OUT, end, page),
            (T_IN, end, page),
            (T_OUT, u64::MAX, page),
            (T_IN, 0, (DATA, MAX_REQUEST_BYTES as u32 + PAGE_LEN)),
        ] {
            assert_eq!(driver.ask(kind, sector, &[part]), S_IOERR, "{kind} at {sector} of {part:?}");
        }
        assert_eq!(driver.ask(99, 0, &[page]), S_UNSUPP);
        assert!(pages.lock().unwrap().is_empty());
        assert_eq!(driver.ask(T_OUT, end - 8, &[page]), S_OK);
    }

    #[test]
    fn a_stream_that_breaks_costs_the_guest_no_page() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("vsock");
        let pages = daemon(&vsock, 2);
        let mut driver = Driver::new(&vsock);
        for page in 0..7 {
            assert_eq!(driver.ask(T_OUT, 8 * page, &[(DATA, PAGE_LEN)]), S_OK);
        }
        assert_eq!(pages.lock().unwrap().len(), 7);
    }

    #[test]
    fn a_guest_without_storage_gets_errors_and_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let mut driver = Driver::new(&dir.path().join("vsock"));
        assert_eq!(driver.ask(T_OUT, 0, &[(DATA, PAGE_LEN)]), S_IOERR);
        assert_eq!(driver.ask(T_IN, 0, &[(DATA, PAGE_LEN)]), S_IOERR);
    }

    /// Requests that are neither answered nor left in the queue would be lost with the process.
    #[test]
    fn a_paused_guest_has_no_request_under_way() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("vsock");
        let pages = daemon(&vsock, usize::MAX);
        let mut driver = Driver::new(&vsock);
        let more = 3;
        let all = MAX_IN_FLIGHT as u16 + more;
        // The numbers of the tests' requests fit the descriptors, eight each.
        assert!(all * 8 <= 512);
        driver.queue.size = 512;
        for page in 0..all {
            driver.request(T_OUT, 8 * u64::from(page), &[(DATA, PAGE_LEN)]);
        }
        assert!(!driver.notify(), "the storage has not answered yet");
        assert!(driver.drain());
        assert_eq!(driver.answered(), all - more);
        assert_eq!(driver.queue.next_avail, all - more, "the others are for the VM that is restored");
        assert_eq!(pages.lock().unwrap().len(), MAX_IN_FLIGHT);

        while driver.answered() < all {
            driver.device.poll_async(std::slice::from_mut(&mut driver.queue), &driver.mem);
            thread::yield_now();
        }
        assert_eq!(pages.lock().unwrap().len(), usize::from(all));
    }

    #[test]
    fn an_answer_for_a_driver_that_reset_the_device_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("vsock");
        let pages = daemon(&vsock, usize::MAX);
        pages.lock().unwrap().insert(0, vec![7; PAGE]);
        let mut driver = Driver::new(&vsock);
        driver.request(T_IN, 0, &[(DATA, PAGE_LEN)]);
        driver.notify();
        driver.device.reset(&driver.mem);
        (driver.queue, driver.made) = (Driver::queue(), 0);

        // The new driver uses the same descriptors, and the answer to its request is not the one that was under way.
        assert_eq!(driver.ask(T_IN, 8, &[(DATA + PAGE_BYTES, PAGE_LEN)]), S_OK);
        assert_eq!(driver.page(DATA), [0; PAGE]);
        assert_eq!(driver.page(DATA + PAGE_BYTES), [0; PAGE]);
        assert_eq!(driver.answered(), 1);
    }
}
