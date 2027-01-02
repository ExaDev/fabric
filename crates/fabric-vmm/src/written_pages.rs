//! Which pages of a guest have been written since they were last read, from the page tables of the processes that map its memory. KVM tells its log only to the VMM, and that VMM clears it for a migration and nothing else.
//!
//! The kernel marks an entry of a page table when it is first written after the marks were cleared (`Documentation/admin-guide/mm/soft-dirty.rst`), also for a write of the guest, which KVM makes through the page table of the VMM. The mark goes with the entry when the kernel takes the page from the process. So every page that was read here is locked in memory, and one that no process has mapped counts as written.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::sync::{Mutex, PoisonError};

use fabric_linux_ffi::pinned_file::{PAGE_BYTES, PinnedFile};

use crate::departing_vm::Page;

/// The bits of an entry of `/proc/<pid>/pagemap`: the page is mapped, or its place in swap is known, and it was written since the marks were cleared.
const MAPPED: u64 = 0b11 << 62;
const WRITTEN: u64 = 1 << 55;
const ENTRY_BYTES: usize = size_of::<u64>();

/// What clears the marks of a process when it is written to its `clear_refs`.
const CLEAR_WRITTEN: &[u8] = b"4";

/// Which files in memory the kernel makes into huge pages. That replaces the entries of a page table, and their marks go.
const HUGE_PAGES: &str = "/sys/kernel/mm/transparent_hugepage/shmem_enabled";

/// Held while the marks of this process are tried, so that no other thread clears them in between.
static TRYING_MARKS: Mutex<()> = Mutex::new(());

/// What the receiver has of a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Received {
    /// Zeros, because it was given nothing else.
    Zeros,
    /// The contents that the page had when it was last read here.
    Contents,
    /// Nobody knows.
    Unknown,
}

/// A file by its device and its inode.
type FileId = (u64, u64);

/// One piece of the memory of a guest, which is a file of its own.
struct Region {
    /// The number of its first page in a snapshot.
    first_page: u64,
    file: File,
    pinned: PinnedFile,
    id: FileId,
    received: Vec<Received>,
}

/// The memory of one guest.
pub struct WrittenPages {
    regions: Vec<Region>,
    /// The processes that have the memory mapped, except this one.
    processes: Vec<u32>,
}

impl WrittenPages {
    /// The memory of the guest whose VMM is the process `vmm`, as `files` with the number of the first page of each. The receiver of the pages has zeros for all of them.
    ///
    /// # Errors
    ///
    /// When this kernel does not mark written pages reliably, and when the memory cannot be locked.
    pub fn new(vmm: u32, files: Vec<(u64, File)>) -> io::Result<Self> {
        let huge_pages = fs::read_to_string(HUGE_PAGES).unwrap_or_default();
        if !keeps_small_pages(&huge_pages) {
            return Err(io::Error::other(format!(
                "the kernel loses track of written pages, because {HUGE_PAGES} is '{}' and not 'never'",
                huge_pages.trim()
            )));
        }
        if !marks_written_pages()? {
            return Err(io::Error::other("this kernel does not track written pages (CONFIG_MEM_SOFT_DIRTY)"));
        }
        let mut regions = Vec::new();
        for (first_page, file) in files {
            let (pinned, meta) = (PinnedFile::map(&file)?, file.metadata()?);
            let received = vec![Received::Zeros; pinned.pages()];
            regions.push(Region { first_page, file, pinned, id: (meta.dev(), meta.ino()), received });
        }
        let mut memory = Self { regions, processes: Vec::new() };
        memory.find_processes()?;
        if !memory.processes.contains(&vmm) {
            return Err(io::Error::other(format!("the VMM {vmm} does not have the memory of its guest mapped")));
        }
        Ok(memory)
    }

    /// Look for the processes that have the memory mapped now. The kernel marks all of a new mapping, so nothing that a process wrote before it was found is lost.
    ///
    /// # Errors
    ///
    /// When the processes cannot be listed.
    pub fn find_processes(&mut self) -> io::Result<()> {
        self.processes = processes_with(&self.regions.iter().map(|region| region.id).collect())?;
        Ok(())
    }

    /// What the receiver has is no longer known, so the next call of [`Self::take`] gives every page.
    pub fn forget_receiver(&mut self) {
        self.regions.iter_mut().for_each(|region| region.received.fill(Received::Unknown));
    }

    /// Whether `files` are the memory that this tracks.
    pub fn is_of(&self, files: &[(u64, File)]) -> io::Result<bool> {
        let mut same = files.len() == self.regions.len();
        for (region, (first_page, file)) in self.regions.iter().zip(files) {
            let meta = file.metadata()?;
            same &= (region.first_page, region.id) == (*first_page, (meta.dev(), meta.ino()));
        }
        Ok(same)
    }

    /// The pages that the receiver does not have as they are now. A write during the call to a page that the receiver has can be missed for good, so the VM has to be paused unless this is the first call, or the first after [`Self::forget_receiver`]. Such a call reads every page that has data, and the next one finds what was written meanwhile.
    ///
    /// # Errors
    ///
    /// When a page table cannot be read. The next call then gives every page.
    pub fn take(&mut self) -> io::Result<Vec<Page>> {
        self.try_take().inspect_err(|_| self.forget_receiver())
    }

    fn try_take(&mut self) -> io::Result<Vec<Page>> {
        let mut mapped: Vec<Vec<bool>> = self.regions.iter().map(|region| vec![false; region.received.len()]).collect();
        let mut written = mapped.clone();
        for &process in &self.processes {
            let mut entries = File::open(format!("/proc/{process}/pagemap"))?;
            for mapping in mappings(process)? {
                let Some(region) = self.regions.iter().position(|region| region.id == mapping.id) else { continue };
                let mut table = vec![0; mapping.pages * ENTRY_BYTES];
                entries.seek(SeekFrom::Start((mapping.address / PAGE_BYTES * ENTRY_BYTES) as u64))?;
                entries.read_exact(&mut table)?;
                let (table, _) = table.as_chunks::<ENTRY_BYTES>();
                for (page, entry) in (mapping.first_page..).zip(table) {
                    let entry = u64::from_ne_bytes(*entry);
                    mapped[region][page] |= entry & MAPPED != 0;
                    written[region][page] |= entry & WRITTEN != 0;
                }
            }
        }
        // Before the pages are read, so that a write during that is marked for the next call.
        for process in &self.processes {
            File::options().write(true).open(format!("/proc/{process}/clear_refs"))?.write_all(CLEAR_WRITTEN)?;
        }
        let mut pages = Vec::new();
        for ((region, mapped), written) in self.regions.iter_mut().zip(mapped).zip(written) {
            let there = pages_with_data(&region.file, region.received.len())?;
            for (page, received) in region.received.iter_mut().enumerate() {
                if *received == Received::Contents && there[page] && mapped[page] && !written[page] {
                    continue;
                }
                // The guest reads zeros where the file has nothing, and reading it here would allocate the page.
                let (contents, now) = if there[page] {
                    (region.pinned.read_page(page), Received::Contents)
                } else {
                    (vec![0; PAGE_BYTES], Received::Zeros)
                };
                let before = std::mem::replace(received, now);
                if before != Received::Zeros || contents.iter().any(|&byte| byte != 0) {
                    pages.push((region.first_page + page as u64, contents));
                }
            }
        }
        Ok(pages)
    }
}

/// Whether the setting `shmem_enabled` leaves pages as they are that no one asked to be huge. A VMM asks for that, so `advise` does not do.
fn keeps_small_pages(setting: &str) -> bool {
    // A kernel without huge pages has no such setting.
    setting.is_empty() || ["[never]", "[deny]"].iter().any(|chosen| setting.contains(chosen))
}

/// Try the marks on a page of this process.
fn marks_written_pages() -> io::Result<bool> {
    let _alone = TRYING_MARKS.lock().unwrap_or_else(PoisonError::into_inner);
    let mut memory = vec![0u8; 2 * PAGE_BYTES];
    // The first whole page.
    let start = memory.as_ptr().align_offset(PAGE_BYTES);
    let page = (memory.as_ptr().addr() + start) / PAGE_BYTES;
    let is_marked = || {
        let mut entry = [0; ENTRY_BYTES];
        let mut entries = File::open("/proc/self/pagemap")?;
        entries.seek(SeekFrom::Start((page * ENTRY_BYTES) as u64))?;
        entries.read_exact(&mut entry)?;
        io::Result::Ok(u64::from_ne_bytes(entry) & WRITTEN != 0)
    };
    memory[start] = std::hint::black_box(1);
    match File::options().write(true).open("/proc/self/clear_refs")?.write_all(CLEAR_WRITTEN) {
        // A kernel without the marks may refuse to clear them.
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => return Ok(false),
        cleared => cleared?,
    }
    let was_cleared = !is_marked()?;
    memory[start] = std::hint::black_box(2);
    std::hint::black_box(&memory);
    Ok(was_cleared && is_marked()?)
}

struct Mapping {
    address: usize,
    pages: usize,
    id: FileId,
    /// The page of the file that the mapping starts with.
    first_page: usize,
}

/// The mappings of files in the process `process`.
fn mappings(process: u32) -> io::Result<Vec<Mapping>> {
    let listed = fs::read_to_string(format!("/proc/{process}/maps"))?;
    listed.lines().filter_map(|line| mapping(line).transpose()).collect()
}

/// A line of `/proc/<pid>/maps`, if it is of a file.
fn mapping(line: &str) -> io::Result<Option<Mapping>> {
    let number = |text: &str| u64::from_str_radix(text, 16).map_err(io::Error::other);
    let mut words = line.split_ascii_whitespace();
    let (Some(range), Some(_), Some(offset), Some(device), Some(inode)) =
        (words.next(), words.next(), words.next(), words.next(), words.next())
    else {
        return Err(io::Error::other(format!("a mapping of the form '{line}'")));
    };
    let (Some((start, end)), Some((major, minor))) = (range.split_once('-'), device.split_once(':')) else {
        return Err(io::Error::other(format!("a mapping of the form '{line}'")));
    };
    let inode: u64 = inode.parse().map_err(io::Error::other)?;
    if inode == 0 {
        return Ok(None);
    }
    let (start, end) = (number(start)? as usize, number(end)? as usize);
    let device = rustix::fs::makedev(number(major)? as u32, number(minor)? as u32);
    let first_page = number(offset)? as usize / PAGE_BYTES;
    Ok(Some(Mapping { address: start, pages: (end - start) / PAGE_BYTES, id: (device, inode), first_page }))
}

/// The processes besides this one that have one of `files` mapped.
fn processes_with(files: &BTreeSet<FileId>) -> io::Result<Vec<u32>> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let Some(process) = entry?.file_name().to_str().and_then(|name| name.parse().ok()) else { continue };
        if process == std::process::id() {
            continue;
        }
        // One that ends meanwhile, or that this user may not look into, is none of the VMM.
        let mapped = mappings(process).unwrap_or_default();
        if mapped.iter().any(|mapping| files.contains(&mapping.id)) {
            found.push(process);
        }
    }
    Ok(found)
}

/// Which of the first `pages` pages of `file` were ever written.
fn pages_with_data(file: &File, pages: usize) -> io::Result<Vec<bool>> {
    use rustix::fs::SeekFrom::{Data, Hole};

    let mut there = vec![false; pages];
    let mut at = 0;
    loop {
        let start = match rustix::fs::seek(file, Data(at)) {
            Ok(start) => start,
            Err(rustix::io::Errno::NXIO) => return Ok(there),
            Err(e) => return Err(e.into()),
        };
        at = rustix::fs::seek(file, Hole(start))?;
        there[start as usize / PAGE_BYTES..(at as usize).div_ceil(PAGE_BYTES).min(pages)].fill(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_pages_are_refused_unless_the_kernel_makes_none() {
        for setting in ["", "always within_size advise [never] deny force\n", "always within_size advise never [deny] force\n"] {
            assert!(keeps_small_pages(setting), "{setting}");
        }
        for setting in ["[always] within_size advise never deny force\n", "always within_size [advise] never deny force\n"] {
            assert!(!keeps_small_pages(setting), "{setting}");
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn a_kernel_without_the_marks_is_refused() {
        let refused = WrittenPages::new(std::process::id(), Vec::new()).err().unwrap();
        assert!(refused.to_string().contains("CONFIG_MEM_SOFT_DIRTY"), "{refused}");
    }
}

/// Linux has the marks on x86-64, and none on ARM64.
#[cfg(all(test, target_arch = "x86_64"))]
mod marks_tests {
    use std::io::{BufRead, BufReader};
    use std::os::fd::AsRawFd;
    use std::process::{Child, Command, Stdio};

    use super::*;

    /// Maps the files in its arguments, and answers each line `<file> <page> <byte>` once it has written that byte to that page.
    const VMM: &str = r#"
import mmap, sys
files = [open(path, "r+b") for path in sys.argv[1:]]
memory = [mmap.mmap(file.fileno(), 0) for file in files]
print("up", flush=True)
for line in sys.stdin:
    file, page, byte = map(int, line.split())
    memory[file][page * 4096] = byte
    print("written", flush=True)
"#;

    struct Vmm(Child, BufReader<std::process::ChildStdout>);

    impl Vmm {
        fn new(files: &[&File]) -> Self {
            let paths = files.iter().map(|file| format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd()));
            let mut child = Command::new("python3")
                .args(["-c", VMM])
                .args(paths)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let answers = BufReader::new(child.stdout.take().unwrap());
            let mut vmm = Self(child, answers);
            vmm.is_done();
            vmm
        }

        fn is_done(&mut self) {
            assert_ne!(self.1.read_line(&mut String::new()).unwrap(), 0, "the process has ended");
        }

        fn write(&mut self, file: usize, page: usize, byte: u8) {
            writeln!(self.0.stdin.as_mut().unwrap(), "{file} {page} {byte}").unwrap();
            self.is_done();
        }
    }

    impl Drop for Vmm {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn memory(pages: usize) -> File {
        let file = File::from(rustix::fs::memfd_create("ch_ram", rustix::fs::MemfdFlags::CLOEXEC).unwrap());
        file.set_len((pages * PAGE_BYTES) as u64).unwrap();
        file
    }

    /// The numbers of the pages with the first byte of each.
    fn taken(memory: &mut WrittenPages) -> Vec<(u64, u8)> {
        memory.take().unwrap().into_iter().map(|(number, page)| (number, page[0])).collect()
    }

    #[test]
    fn only_what_was_written_since_is_taken_again() {
        let (low, high) = (memory(4), memory(3));
        let mut vmm = Vmm::new(&[&low, &high]);
        vmm.write(0, 1, 10);
        vmm.write(0, 2, 0);
        vmm.write(1, 2, 20);
        let files = || vec![(0, low.try_clone().unwrap()), (4, high.try_clone().unwrap())];
        let mut pages = WrittenPages::new(vmm.0.id(), files()).unwrap();
        // The receiver has zeros already.
        assert_eq!(taken(&mut pages), [(1, 10), (6, 20)]);
        assert_eq!(taken(&mut pages), []);
        vmm.write(0, 1, 11);
        // Zeros and a page that was not there count from now on.
        vmm.write(1, 2, 0);
        vmm.write(1, 0, 30);
        assert_eq!(taken(&mut pages), [(1, 11), (4, 30), (6, 0)]);
        assert_eq!(taken(&mut pages), []);

        // A second process that shares the memory, as a device server does.
        let mut server = Vmm::new(&[&low]);
        server.write(0, 3, 39);
        pages.find_processes().unwrap();
        assert!(taken(&mut pages).contains(&(3, 39)));
        assert_eq!(taken(&mut pages), []);
        server.write(0, 3, 40);
        assert_eq!(taken(&mut pages), [(3, 40)]);

        // The guest gave a page back.
        let punch = rustix::fs::FallocateFlags::PUNCH_HOLE | rustix::fs::FallocateFlags::KEEP_SIZE;
        rustix::fs::fallocate(&low, punch, PAGE_BYTES as u64, PAGE_BYTES as u64).unwrap();
        assert_eq!(taken(&mut pages), [(1, 0)]);
        assert_eq!(taken(&mut pages), []);

        assert!(pages.is_of(&files()).unwrap());
        assert!(!pages.is_of(&files()[..1]).unwrap());
        assert!(!pages.is_of(&[(0, memory(4)), (4, high.try_clone().unwrap())]).unwrap());
    }

    #[test]
    fn after_a_failure_everything_is_taken_again() {
        let file = memory(2);
        let mut vmm = Vmm::new(&[&file]);
        vmm.write(0, 0, 1);
        vmm.write(0, 1, 0);
        let mut pages = WrittenPages::new(vmm.0.id(), vec![(0, file.try_clone().unwrap())]).unwrap();
        assert_eq!(taken(&mut pages), [(0, 1)]);
        let processes = std::mem::replace(&mut pages.processes, vec![u32::MAX]);
        pages.take().unwrap_err();
        pages.processes = processes;
        assert_eq!(taken(&mut pages), [(0, 1), (1, 0)]);
    }

    #[test]
    fn a_vmm_without_the_memory_is_refused() {
        let refused = WrittenPages::new(std::process::id(), vec![(0, memory(1))]).err().unwrap();
        assert!(refused.to_string().contains("mapped"), "{refused}");
    }
}
