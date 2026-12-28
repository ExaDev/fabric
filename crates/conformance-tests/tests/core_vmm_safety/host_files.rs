//! Contract 6: the swap disk of a guest takes no room of its own on the host, and a guest maps no more of a file than its window allows. For the jail see `core_vmm_jail`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

use fabric_schema::arm64_state::CORE_VMM_VIRTIO_MEM_BASE_GPA;
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp, HOST_FLEET_VSOCK_PORT};
use fabric_vmm::core_vmm::pmem::{IMAGE_ALIGN_BYTES, VirtioPmemDevice, image_len};
use fabric_vmm::core_vmm::requests::{HostFile, HostFiles};
use fabric_vmm::core_vmm::swap::{DeviceThread, VirtioSwapDevice};
use fabric_vmm::core_vmm::{CoreVmmBootSpec, CoreVmmMemory, CoreVmmWorkerReq};

use crate::driver::{DISK_ERROR, DISK_OK, DISK_READ, DISK_WRITE, DRIVER_BYTES, Driver, Part, disk_header};

const PAGE: usize = 4_096;
const SECTOR: u64 = 512;
const DISK_DISCARD: u32 = 11;
/// More than any host here has.
const SWAP_BYTES: u64 = 1 << 40;
/// Where the storage of the fleet takes no page.
const REFUSED: u64 = 2 * PAGE as u64;

/// A VM with the kernel, the sockets, the swap and the DAX image that `dir` has.
fn spec(dir: &Path) -> CoreVmmBootSpec {
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    CoreVmmBootSpec {
        kernel_path: at("kernel"),
        initrd_path: None,
        cmdline: String::new(),
        vcpus: 1,
        memory_bytes: 0,
        disk_path: None,
        disk_readonly: false,
        workspace_dir: None,
        vsock_socket: Some(at("vsock")),
        net_socket: None,
        serial_log: None,
        guest_cid: 3,
        enable_vsock: true,
        use_mmio_timer_24mhz: false,
        max_vcpus: None,
        max_memory_bytes: None,
        swap_bytes: Some(SWAP_BYTES),
        dax_image_path: Some(at("image")),
        dax_window_max: 0,
        pool_limits: None,
        elasticity: None,
    }
}

/// The descriptors with which the process of the VM is asked to boot it.
fn host_files(dir: &Path) -> HostFiles {
    File::create(dir.join("kernel")).unwrap();
    File::create(dir.join("image")).unwrap();
    HostFiles::open(&CoreVmmWorkerReq::Boot { spec: spec(dir) }).unwrap()
}

/// The pages that the storage of the fleet holds, by their offset on the disk.
type Pages = Arc<Mutex<BTreeMap<u64, Vec<u8>>>>;

/// Serve one stream of swap requests as a daemon does, and close it after `requests` of them.
fn serve(stream: &mut UnixStream, pages: &Pages, requests: usize) -> io::Result<()> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let mut asked = vec![0; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut asked)?;
    assert!(matches!(minicbor::decode(&asked), Ok(GuestFleetReq::SwapStream)));
    let ready = minicbor::to_vec(GuestFleetResp::StreamReady).unwrap();
    stream.write_all(&(ready.len() as u32).to_be_bytes())?;
    stream.write_all(&ready)?;
    for _ in 0..requests {
        let mut request = [0; 13];
        stream.read_exact(&mut request)?;
        let offset = u64::from_le_bytes(request[1..9].try_into().unwrap());
        let length = u32::from_le_bytes(request[9..].try_into().unwrap());
        assert_eq!(length as usize, PAGE);
        let answer = match request[0] {
            0 => pages.lock().unwrap().get(&offset).cloned().unwrap_or_else(|| vec![0; PAGE]),
            1 => {
                let mut page = vec![0; PAGE];
                stream.read_exact(&mut page)?;
                if offset == REFUSED {
                    stream.write_all(&[1, 0, 0, 0, 0])?;
                    continue;
                }
                pages.lock().unwrap().insert(offset, page);
                Vec::new()
            }
            2 => {
                pages.lock().unwrap().remove(&offset);
                Vec::new()
            }
            other => panic!("operation {other}"),
        };
        stream.write_all(&[0])?;
        stream.write_all(&(answer.len() as u32).to_le_bytes())?;
        stream.write_all(&answer)?;
    }
    Ok(())
}

#[test]
fn a_swap_disk_holds_only_the_pages_that_are_out() {
    const LAST: u64 = SWAP_BYTES - PAGE as u64;
    let dir = tempfile::tempdir().unwrap();
    let pages = Pages::default();
    let daemon = UnixListener::bind(dir.path().join(format!("vsock_{HOST_FLEET_VSOCK_PORT}"))).unwrap();
    let stored = Arc::clone(&pages);
    // Every stream breaks after two requests, as when the daemon restarts. The guest does not notice.
    thread::spawn(move || {
        for stream in daemon.incoming() {
            // Fails when the disk is gone.
            let _ = serve(&mut stream.unwrap(), &stored, 2);
        }
    });

    let streams = host_files(dir.path()).take(HostFile::Swap).unwrap();
    let mem = CoreVmmMemory::new_mock(DRIVER_BYTES as usize);
    let device = VirtioSwapDevice::new(SWAP_BYTES, streams, DeviceThread::default()).unwrap();
    let mut disk = Driver::bind(&mem, 0, Box::new(device), !0).unwrap();
    assert_eq!(disk.config_u64(0) * SECTOR, SWAP_BYTES);
    let mut write = |offset: u64, page: &[u8]| {
        disk.request(0, &[Part::Give(&disk_header(DISK_WRITE, offset / SECTOR)), Part::Give(page), Part::Take(1)])
    };
    let (first, last) = ([1; PAGE], [2; PAGE]);
    assert_eq!(write(0, &first), [DISK_OK]);
    assert_eq!(write(LAST, &last), [DISK_OK]);
    // Nothing goes past the end, nor beside the pages.
    assert_eq!(write(SWAP_BYTES, &first), [DISK_ERROR]);
    assert_eq!(write(SECTOR, &first), [DISK_ERROR]);
    // The guest keeps a page that the storage did not take.
    assert_eq!(write(REFUSED, &first), [DISK_ERROR]);
    assert_eq!(*pages.lock().unwrap(), BTreeMap::from([(0, first.to_vec()), (LAST, last.to_vec())]));

    let mut read = |offset: u64| {
        disk.request(0, &[Part::Give(&disk_header(DISK_READ, offset / SECTOR)), Part::Take(PAGE), Part::Take(1)])
    };
    for (offset, content) in [(0, first), (LAST, last), (PAGE as u64, [0; PAGE])] {
        assert_eq!(read(offset), [&content[..], &[DISK_OK]].concat());
    }

    let mut range = [0; 16];
    range[..8].copy_from_slice(&(LAST / SECTOR).to_le_bytes());
    range[8..12].copy_from_slice(&(PAGE as u32 / SECTOR as u32).to_le_bytes());
    let discarded = disk.request(0, &[Part::Give(&disk_header(DISK_DISCARD, 0)), Part::Give(&range), Part::Take(1)]);
    assert_eq!(discarded, [DISK_OK]);
    assert_eq!(*pages.lock().unwrap(), BTreeMap::from([(0, first.to_vec())]));
}

#[test]
fn a_guest_maps_a_file_only_whole_and_within_its_window() {
    const LEN: u64 = 2 * IMAGE_ALIGN_BYTES;
    let dir = tempfile::tempdir().unwrap();
    let mut files = host_files(dir.path());
    let owner = File::options().write(true).open(dir.path().join("image")).unwrap();
    let image = files.file(HostFile::DaxImage).unwrap();
    // The guest maps whole sections, so a part of one would end in nothing.
    for len in [0, LEN - IMAGE_ALIGN_BYTES / 2] {
        owner.set_len(len).unwrap();
        assert!(image_len(&image, LEN).is_err(), "an image of {len} bytes");
    }
    owner.set_len(LEN).unwrap();
    assert_eq!(image_len(&image, LEN), Ok(LEN));
    // A confidential guest has a window of nothing.
    for window in [0, LEN - 1] {
        assert!(image_len(&image, window).is_err(), "a window of {window} bytes");
    }
    assert!((&image).write_all(b"x").is_err(), "the file is open to read");

    let mem = CoreVmmMemory::new_mock(DRIVER_BYTES as usize);
    let device = VirtioPmemDevice::new(CORE_VMM_VIRTIO_MEM_BASE_GPA, LEN);
    let mut driver = Driver::bind(&mem, 0, Box::new(device), !0).unwrap();
    assert_eq!((driver.config_u64(0), driver.config_u64(8)), (CORE_VMM_VIRTIO_MEM_BASE_GPA, LEN));
    let flush = 0u32.to_le_bytes();
    assert_eq!(driver.request(0, &[Part::Give(&flush), Part::Take(4)]), [0; 4]);
}
