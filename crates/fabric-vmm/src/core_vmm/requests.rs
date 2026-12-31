//! Requests to a `fabric-vmm-worker`, and the files of the host that they are about.
//!
//! The worker opens no path. A request names paths for the process that sends it, which opens them. A frame that describes each descriptor follows the request, and then one byte with the descriptors, if there are any.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use minicbor::{Decode, Encode};

use crate::core_vmm::host_tree::HostTree;
use crate::core_vmm::nameservers;
use crate::core_vmm::protocol::{CoreVmmBootSpec, CoreVmmWorkerReq};
use crate::core_vmm::{swap, vsock_services};
use crate::descriptors::{receive_with_descriptors, send_with_descriptors};

/// The files of a snapshot in its directory.
pub const STATE_FILE: &str = "core-vmm-state.cbor";
pub const RAM_FILE: &str = "memory.raw";
pub const HOTPLUG_RAM_FILE: &str = "virtio-mem.bin";
pub const DIRTY_PAGES_FILE: &str = "dirty-pages.bin";

const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// What a descriptor is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Encode, Decode)]
#[cbor(index_only)]
pub enum HostFile {
    #[n(0)]
    Kernel,
    #[n(1)]
    Initrd,
    #[n(2)]
    Disk,
    #[n(3)]
    SerialLog,
    /// The socket on which the host connects to the guest.
    #[n(4)]
    Vsock,
    /// The end of a socket pair on which the worker asks for connections to services of the host.
    #[n(5)]
    VsockServices,
    /// The socket that carries the frames of a further host in the network of the VM.
    #[n(6)]
    Net,
    #[n(7)]
    Workspace,
    #[n(8)]
    State,
    #[n(9)]
    Ram,
    /// The memory that was plugged in. It is empty if none was.
    #[n(10)]
    HotplugRam,
    #[n(11)]
    DirtyPages,
    /// The file or directory that a running VM is given.
    #[n(12)]
    Share,
    /// The random bytes of this host.
    #[n(13)]
    Random,
    /// The end of a socket pair on which the worker asks for the nameservers of the host.
    #[n(14)]
    Nameservers,
    /// The end of a socket pair on which the worker asks for streams to the swap of the VM.
    #[n(15)]
    Swap,
    /// The file that the guest reads in the page cache of the host.
    #[n(16)]
    DaxImage,
}

/// What a frame says about a descriptor.
#[derive(Debug, Clone, Encode, Decode)]
struct Passed {
    #[n(0)]
    what: HostFile,
    /// The token by which a process in a macOS sandbox reaches the files below the descriptor. The other systems need none.
    #[n(1)]
    access: Option<String>,
}

/// The open files of a request.
#[derive(Debug, Default)]
pub struct HostFiles {
    open: BTreeMap<HostFile, OwnedFd>,
    /// The tokens of [`Passed`].
    access: BTreeMap<HostFile, String>,
    /// Where the memory that was plugged in is written.
    hotplug_ram: Option<PathBuf>,
}

impl HostFiles {
    /// Open the files that `req` names, make those that it writes, and listen on its sockets.
    ///
    /// # Errors
    ///
    /// The path of the first that failed, and why.
    pub fn open(req: &CoreVmmWorkerReq) -> io::Result<Self> {
        let mut files = Self::default();
        match req {
            CoreVmmWorkerReq::Boot { spec } => {
                files.add(HostFile::Kernel, Path::new(&spec.kernel_path), open_to_read)?;
                if let Some(initrd) = &spec.initrd_path {
                    files.add(HostFile::Initrd, Path::new(initrd), open_to_read)?;
                }
                files.add_devices(spec)?;
            }
            CoreVmmWorkerReq::Restore { snap_dir, spec, .. } => {
                let dir = Path::new(snap_dir);
                files.add(HostFile::State, &dir.join(STATE_FILE), open_to_read)?;
                files.add(HostFile::Ram, &dir.join(RAM_FILE), open_to_read)?;
                let hotplug_ram = dir.join(HOTPLUG_RAM_FILE);
                if hotplug_ram.is_file() {
                    files.add(HostFile::HotplugRam, &hotplug_ram, open_to_read)?;
                }
                files.add_devices(spec)?;
            }
            CoreVmmWorkerReq::Snapshot { out_dir } => files.add_snapshot(Path::new(out_dir), true)?,
            CoreVmmWorkerReq::SnapshotDelta { out_dir, full_ram, .. } => {
                files.add_snapshot(Path::new(out_dir), *full_ram)?;
            }
            CoreVmmWorkerReq::DumpRamLive { out_path } => files.add_ram(Path::new(out_path))?,
            CoreVmmWorkerReq::TakeDirtyRamDelta { out_path } => {
                files.add(HostFile::DirtyPages, Path::new(out_path), open_to_replace)?;
            }
            CoreVmmWorkerReq::AttachShare { source, read_only, .. } => {
                files.add_tree(HostFile::Share, Path::new(source), *read_only)?;
            }
            CoreVmmWorkerReq::Ping
            | CoreVmmWorkerReq::HostProfile
            | CoreVmmWorkerReq::Pause
            | CoreVmmWorkerReq::Resume
            | CoreVmmWorkerReq::EnableDirtyLog
            | CoreVmmWorkerReq::TakeDirtyRamPages
            | CoreVmmWorkerReq::TestLevel0Paging { .. }
            | CoreVmmWorkerReq::SetShadowLiveActive { .. }
            | CoreVmmWorkerReq::Shutdown
            | CoreVmmWorkerReq::ResizeMemory { .. }
            | CoreVmmWorkerReq::SetBalloon { .. }
            | CoreVmmWorkerReq::SetCpuBudget { .. }
            | CoreVmmWorkerReq::MemoryStatus
            | CoreVmmWorkerReq::TakeWorkspaceChanges
            | CoreVmmWorkerReq::DetachShare { .. }
            | CoreVmmWorkerReq::HoldFrames { .. } => {}
        }
        Ok(files)
    }

    fn add(
        &mut self,
        what: HostFile,
        path: &Path,
        open: impl FnOnce(&Path) -> io::Result<OwnedFd>,
    ) -> io::Result<()> {
        let opened =
            open(path).map_err(|e| io::Error::new(e.kind(), format!("{what:?} {}: {e}", path.display())))?;
        self.open.insert(what, opened);
        Ok(())
    }

    /// Add the file or the directory at `path`, which leads to nothing beside or above it.
    fn add_tree(&mut self, what: HostFile, path: &Path, read_only: bool) -> io::Result<()> {
        self.add(what, path, |path| {
            #[cfg(target_os = "linux")]
            if path.is_dir() {
                return fabric_linux_ffi::vmm_jail::detached_tree(path, read_only);
            }
            Ok(HostTree::open(path, read_only)?.into())
        })?;
        #[cfg(target_os = "macos")]
        self.access.insert(what, fabric_macos_ffi::vmm_sandbox::access_token(path, read_only)?);
        Ok(())
    }

    /// The files behind the devices of a VM, which one that boots and one that is restored both have.
    fn add_devices(&mut self, spec: &CoreVmmBootSpec) -> io::Result<()> {
        if let Some(disk) = &spec.disk_path {
            self.add(HostFile::Disk, Path::new(disk), |path| {
                Ok(OpenOptions::new().read(true).write(!spec.disk_readonly).open(path)?.into())
            })?;
        }
        if let Some(image) = &spec.dax_image_path {
            self.add(HostFile::DaxImage, Path::new(image), open_to_read)?;
        }
        if let Some(log) = &spec.serial_log {
            self.add(HostFile::SerialLog, Path::new(log), |path| {
                Ok(OpenOptions::new().create(true).append(true).open(path)?.into())
            })?;
        }
        if let Some(vsock) = spec.vsock_socket.as_deref().filter(|_| spec.enable_vsock) {
            self.add(HostFile::Vsock, Path::new(vsock), |path| Ok(listen_privately(path)?.into()))?;
            self.add(HostFile::VsockServices, Path::new(vsock), vsock_services::serve)?;
            if spec.swap_bytes.is_some() {
                self.add(HostFile::Swap, Path::new(vsock), swap::serve)?;
            }
        }
        if let Some(net) = &spec.net_socket {
            self.add(HostFile::Net, Path::new(net), |path| Ok(listen_privately(path)?.into()))?;
        }
        if spec.has_network() {
            self.open.insert(HostFile::Nameservers, nameservers::serve()?);
        }
        if let Some(workspace) = spec.workspace_dir.as_deref().map(Path::new) {
            make_dir(workspace)?;
            self.add_tree(HostFile::Workspace, workspace, false)?;
        }
        self.add(HostFile::Random, Path::new("/dev/urandom"), open_to_read)
    }

    fn add_snapshot(&mut self, dir: &Path, full_ram: bool) -> io::Result<()> {
        make_dir(dir)?;
        self.add(HostFile::State, &dir.join(STATE_FILE), open_to_replace)?;
        if full_ram {
            self.add_ram(&dir.join(RAM_FILE))
        } else {
            self.add(HostFile::DirtyPages, &dir.join(DIRTY_PAGES_FILE), open_to_replace)
        }
    }

    /// The file `ram`, and the one beside it for memory that was plugged in.
    fn add_ram(&mut self, ram: &Path) -> io::Result<()> {
        self.add(HostFile::Ram, ram, open_to_replace)?;
        let hotplug_ram = ram.with_file_name(HOTPLUG_RAM_FILE);
        self.add(HostFile::HotplugRam, &hotplug_ram, open_to_replace)?;
        self.hotplug_ram = Some(hotplug_ram);
        Ok(())
    }

    /// Remove the file for memory that was plugged in, if none was. The readers of a snapshot take a file that is there for such memory.
    pub(super) fn remove_unused(&self) -> io::Result<()> {
        match &self.hotplug_ram {
            Some(path) if fs::metadata(path)?.len() == 0 => fs::remove_file(path),
            _ => Ok(()),
        }
    }

    /// Take the descriptor for `what`, if one came.
    pub fn take(&mut self, what: HostFile) -> Option<OwnedFd> {
        self.open.remove(&what)
    }

    /// Take the file for `what`.
    ///
    /// # Errors
    ///
    /// If none came.
    pub fn file(&mut self, what: HostFile) -> Result<File, String> {
        self.take(what).map(File::from).ok_or_else(|| format!("the request came without {what:?}"))
    }

    /// Take the file or directory for `what` that a guest is to see.
    ///
    /// # Errors
    ///
    /// If none came, or this process may not reach what is below it.
    pub fn tree(&mut self, what: HostFile) -> Result<HostTree, String> {
        let root = self.file(what)?.into();
        #[cfg(target_os = "macos")]
        let tree = match self.access.remove(&what) {
            Some(token) => HostTree::from_fd_with_access(root, &token),
            None => HostTree::from_fd(root),
        };
        #[cfg(not(target_os = "macos"))]
        let tree = HostTree::from_fd(root);
        tree.map_err(|e| format!("{what:?}: {e}"))
    }
}

fn make_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path).map_err(|e| io::Error::new(e.kind(), format!("make {}: {e}", path.display())))
}

fn open_to_read(path: &Path) -> io::Result<OwnedFd> {
    Ok(File::open(path)?.into())
}

/// Open a file whose content the worker replaces. It is the worker that empties the file, so that a request which fails before that leaves it.
fn open_to_replace(path: &Path) -> io::Result<OwnedFd> {
    Ok(OpenOptions::new().write(true).create(true).truncate(false).open(path)?.into())
}

/// Listen at `path` for this user alone, instead of what listened there before.
pub(super) fn listen_privately(path: &Path) -> io::Result<UnixListener> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Write `message` with its length before it.
pub fn write_frame(stream: &mut UnixStream, message: &impl Encode<()>) -> io::Result<()> {
    let bytes = minicbor::to_vec(message).map_err(io::Error::other)?;
    let length = u32::try_from(bytes.len()).map_err(io::Error::other)?;
    stream.write_all(&length.to_le_bytes())?;
    stream.write_all(&bytes)
}

/// Read what [`write_frame`] wrote.
pub fn read_frame<T: for<'b> Decode<'b, ()>>(stream: &mut UnixStream) -> io::Result<T> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("a frame of {length} bytes")));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes)?;
    minicbor::decode(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("decode a frame: {e}")))
}

/// Send `req` and the descriptors of `files`.
pub fn send_request(stream: &mut UnixStream, req: &CoreVmmWorkerReq, files: &HostFiles) -> io::Result<()> {
    write_frame(stream, req)?;
    let passed: Vec<Passed> =
        files.open.keys().map(|&what| Passed { what, access: files.access.get(&what).cloned() }).collect();
    write_frame(stream, &passed)?;
    if !passed.is_empty() {
        let descriptors: Vec<_> = files.open.values().map(AsFd::as_fd).collect();
        send_with_descriptors(&*stream, &[0], &descriptors)?;
    }
    Ok(())
}

/// Receive what [`send_request`] sent.
///
/// # Errors
///
/// If the descriptors are not as many as the request says, so that none is taken for another.
pub fn receive_request(stream: &mut UnixStream) -> io::Result<(CoreVmmWorkerReq, HostFiles)> {
    let req = read_frame(stream)?;
    let passed: Vec<Passed> = read_frame(stream)?;
    let descriptors = if passed.is_empty() { Vec::new() } else { receive_with_descriptors(&*stream, &mut [0])?.1 };
    let sent = descriptors.len();
    let open: BTreeMap<_, _> = passed.iter().map(|passed| passed.what).zip(descriptors).collect();
    if sent != passed.len() || open.len() != passed.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a request came with {sent} descriptors for {passed:?}"),
        ));
    }
    let access = passed.into_iter().filter_map(|Passed { what, access }| Some((what, access?))).collect();
    Ok((req, HostFiles { open, access, hotplug_ram: None }))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::core_vmm::shares::HostShares;

    /// What a worker gets of `req`.
    fn received(req: &CoreVmmWorkerReq) -> io::Result<(CoreVmmWorkerReq, HostFiles)> {
        let (mut own, mut worker) = UnixStream::pair()?;
        send_request(&mut own, req, &HostFiles::open(req)?)?;
        receive_request(&mut worker)
    }

    fn text(path: &Path) -> String {
        path.to_str().unwrap().to_owned()
    }

    fn read(file: File) -> String {
        io::read_to_string(file).unwrap()
    }

    #[test]
    fn a_vm_boots_from_the_files_that_were_open_when_it_was_asked_to() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| text(&dir.path().join(name));
        for name in ["kernel", "initrd", "disk", "image"] {
            fs::write(at(name), name).unwrap();
        }
        fs::write(at("serial"), "before\n").unwrap();
        let spec = CoreVmmBootSpec {
            kernel_path: at("kernel"),
            initrd_path: Some(at("initrd")),
            cmdline: String::new(),
            vcpus: 1,
            memory_bytes: 0,
            disk_path: Some(at("disk")),
            disk_readonly: true,
            workspace_dir: Some(at("work/space")),
            vsock_socket: Some(at("vsock")),
            net_socket: Some(at("net")),
            serial_log: Some(at("serial")),
            guest_cid: 3,
            enable_vsock: true,
            use_mmio_timer_24mhz: false,
            max_vcpus: None,
            max_memory_bytes: None,
            swap_bytes: Some(1 << 30),
            dax_image_path: Some(at("image")),
            dax_window_max: 0,
            pool_limits: None,
            elasticity: None,
        };
        let (_, mut files) = received(&CoreVmmWorkerReq::Boot { spec: spec.clone() }).unwrap();
        for name in ["kernel", "initrd", "disk"] {
            fs::write(at("other"), "other").unwrap();
            fs::rename(at("other"), at(name)).unwrap();
        }
        for (what, content) in [(HostFile::Kernel, "kernel"), (HostFile::Initrd, "initrd"), (HostFile::DaxImage, "image")] {
            assert_eq!(read(files.file(what).unwrap()), content);
        }
        let mut disk = files.file(HostFile::Disk).unwrap();
        assert!(disk.write_all(b"x").is_err(), "the disk is read-only");
        files.file(HostFile::SerialLog).unwrap().write_all(b"after\n").unwrap();
        assert_eq!(fs::read_to_string(at("serial")).unwrap(), "before\nafter\n");
        for (what, name) in [(HostFile::Vsock, "vsock"), (HostFile::Net, "net")] {
            let listener = UnixListener::from(files.take(what).unwrap());
            let _client = UnixStream::connect(at(name)).unwrap();
            listener.accept().unwrap();
        }
        assert!(files.tree(HostFile::Workspace).unwrap().is_dir());
        assert!(files.take(HostFile::VsockServices).is_some());
        assert!(files.take(HostFile::Nameservers).is_some());
        assert!(files.take(HostFile::Swap).is_some());
        files.file(HostFile::Random).unwrap().read_exact(&mut [0; 16]).unwrap();
        assert!(files.open.is_empty());

        let absent = CoreVmmBootSpec { kernel_path: at("absent"), ..spec };
        let refused = received(&CoreVmmWorkerReq::Boot { spec: absent }).unwrap_err();
        assert!(refused.to_string().contains(&at("absent")), "{refused}");
    }

    #[test]
    fn a_share_is_what_the_sender_opened_and_not_what_has_its_path_now() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("file"), "shared").unwrap();
        let req = |source: &Path, read_only| CoreVmmWorkerReq::AttachShare {
            name: "0".into(),
            source: text(source),
            read_only,
        };
        let (_, mut files) = received(&req(&source, true)).unwrap();
        let tree = files.tree(HostFile::Share).unwrap();
        let moved = dir.path().join("moved");
        fs::rename(&source, &moved).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(source.join("file"), "private").unwrap();
        assert_eq!(read(tree.open_file(Path::new("file"), true, false).unwrap()), "shared");
        HostShares::default().attach("0", tree, true).unwrap();

        let file = moved.join("file");
        for (read_only, writable) in [(true, false), (false, true)] {
            let (_, mut files) = received(&req(&file, read_only)).unwrap();
            let sent = files.file(HostFile::Share).unwrap().write(b"S").is_ok();
            assert_eq!(sent, writable, "a worker that may only read a file can write it");
        }
        assert!(received(&req(&dir.path().join("absent"), false)).is_err());
    }

    #[test]
    fn a_snapshot_has_a_file_for_plugged_memory_only_if_there_is_some() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("snapshot");
        let hotplug_ram = out.join(HOTPLUG_RAM_FILE);
        let request = |full_ram| CoreVmmWorkerReq::SnapshotDelta { out_dir: text(&out), resume_after: false, full_ram };
        let files = HostFiles::open(&request(true)).unwrap();
        assert!(out.join(STATE_FILE).is_file() && out.join(RAM_FILE).is_file() && hotplug_ram.is_file());
        files.remove_unused().unwrap();
        assert!(!hotplug_ram.exists());

        let mut files = HostFiles::open(&request(true)).unwrap();
        files.file(HostFile::HotplugRam).unwrap().write_all(b"plugged").unwrap();
        files.remove_unused().unwrap();
        assert!(hotplug_ram.exists());
        let snapshot = CoreVmmWorkerReq::Snapshot { out_dir: text(&out) };
        let mut files = HostFiles::open(&snapshot).unwrap();
        assert_eq!(fs::read_to_string(&hotplug_ram).unwrap(), "plugged", "a snapshot that fails leaves the last one");
        assert!(files.take(HostFile::DirtyPages).is_none());

        let mut files = HostFiles::open(&request(false)).unwrap();
        assert!(files.take(HostFile::DirtyPages).is_some() && files.take(HostFile::Ram).is_none());
    }

    #[test]
    fn descriptors_that_do_not_match_what_the_request_says_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (mut own, mut worker) = UnixStream::pair().unwrap();
        write_frame(&mut own, &CoreVmmWorkerReq::Ping).unwrap();
        write_frame(&mut own, &[HostFile::Kernel, HostFile::Initrd].map(|what| Passed { what, access: None }).to_vec()).unwrap();
        let file = File::create(dir.path().join("kernel")).unwrap();
        send_with_descriptors(&own, &[0], &[file.as_fd()]).unwrap();
        let refused = receive_request(&mut worker).unwrap_err();
        assert!(refused.to_string().contains("1 descriptors"), "{refused}");
    }
}
