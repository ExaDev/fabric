//! Pure-Rust `objc2` driver for Apple `Virtualization.framework` (`core.vz`).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Configuration for booting a Linux microVM under Apple `Virtualization.framework`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VzVmConfig {
    pub kernel_path: PathBuf,
    pub initrd_path: Option<PathBuf>,
    pub cmdline: String,
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub virtiofs_shares: Vec<(String, PathBuf, bool)>,
    pub disk_images: Vec<(PathBuf, bool)>,
    pub enable_rosetta: bool,
    pub enable_vsock: bool,
    pub enable_nested_virt: bool,
    pub timeout_secs: u64,
    #[serde(default)]
    pub enable_net: bool,
    #[serde(default)]
    pub enable_gpu: bool,
    #[serde(default)]
    pub mac_address: Option<String>,
}

/// Structured live execution report produced by `AppleVirtualizationDriver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VzBootReport {
    pub started: bool,
    pub nested_virtualization_supported: bool,
    pub rosetta_attached: bool,
    pub final_state: i64,
    pub boot_duration_ms: u64,
    pub serial_output: String,
    pub snapshot_saved_bytes: Option<u64>,
}

/// Pure-Rust `Virtualization.framework` (`core.vz`) controller.
#[derive(Debug, Default, Clone, Copy)]
pub struct AppleVirtualizationDriver;

impl AppleVirtualizationDriver {
    #[must_use]
    pub fn is_supported() -> bool {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: Class-level read-only capability query on Virtualization.framework.
            unsafe { objc2_virtualization::VZVirtualMachine::isSupported() }
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    #[must_use]
    pub fn is_nested_virtualization_supported() -> bool {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: Class-level read-only query on M3+ nested virtualization capability.
            unsafe {
                objc2_virtualization::VZGenericPlatformConfiguration::isNestedVirtualizationSupported()
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    /// Boot a Linux VM via `Virtualization.framework`, capture console output, optionally save
    /// state if `save_state_path` is supplied while running/paused, and wait cleanly for exit.
    pub fn boot_and_collect_serial(
        cfg: &VzVmConfig,
        save_state_path: Option<&std::path::Path>,
    ) -> Result<VzBootReport, String> {
        #[cfg(target_os = "macos")]
        {
            boot_macos_vz(cfg, save_state_path)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (cfg, save_state_path, Duration::from_millis(1), Instant::now());
            Err("AppleVirtualizationDriver is only supported on macOS hosts".to_string())
        }
    }

    /// Start a long-lived interactive Linux VM under `Virtualization.framework`, exposing a
    /// Cloud-Hypervisor-compatible host `vsock_unix_socket` (`CONNECT <port>\n` -> `OK 0\n`) and
    /// forwarding guest-initiated connections on `guest_to_host_ports` to `<vsock_unix_socket>_<port>`.
    pub fn start_live_vm(
        cfg: &VzVmConfig,
        vsock_unix_socket: &std::path::Path,
        guest_to_host_ports: &[u32],
    ) -> Result<LiveVzVmHandle, String> {
        #[cfg(target_os = "macos")]
        {
            start_live_macos_vz(cfg, vsock_unix_socket, guest_to_host_ports)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (cfg, vsock_unix_socket, guest_to_host_ports);
            Err("LiveVzVmHandle is only supported on macOS hosts".to_string())
        }
    }
}

/// A directory of the host that a guest is shown, and whether it can only read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedDir {
    pub source: PathBuf,
    pub read_only: bool,
}

/// Directories of the host by the name that the guest finds them under.
type SharedDirs = std::collections::BTreeMap<String, SharedDir>;

/// Handle to a running interactive `Virtualization.framework` guest.
pub struct LiveVzVmHandle {
    vsock_socket: PathBuf,
    #[cfg(target_os = "macos")]
    shared_dirs: std::sync::Mutex<SharedDirs>,
    #[cfg(target_os = "macos")]
    serial_buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    #[cfg(target_os = "macos")]
    running: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(target_os = "macos")]
    orders: std::sync::mpsc::Sender<LiveVzOrder>,
    #[cfg(target_os = "macos")]
    vm_thread: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// What the thread of a live guest is to do with it.
#[cfg(target_os = "macos")]
enum LiveVzOrder {
    Stop,
    /// Stop its processors, or start them again, and answer when that is done.
    SetPaused(bool, std::sync::mpsc::SyncSender<Result<(), String>>),
    /// Have it see these directories and no others from now on, and answer when it does.
    ShowDirs(SharedDirs, std::sync::mpsc::SyncSender<Result<(), String>>),
}

impl std::fmt::Debug for LiveVzVmHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveVzVmHandle")
            .field("vsock_socket", &self.vsock_socket)
            .field("running", &self.is_running())
            .finish()
    }
}

impl LiveVzVmHandle {
    #[must_use]
    pub fn vsock_socket(&self) -> &std::path::Path {
        &self.vsock_socket
    }

    #[must_use]
    pub fn is_running(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.running.load(std::sync::atomic::Ordering::Acquire)
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    #[must_use]
    pub fn serial_output(&self) -> String {
        #[cfg(target_os = "macos")]
        {
            self.serial_buf
                .lock()
                .map(|g| String::from_utf8_lossy(&g).into_owned())
                .unwrap_or_default()
        }
        #[cfg(not(target_os = "macos"))]
        {
            String::new()
        }
    }

    /// Stop the processors of the guest, or start them again. Its memory and devices stay.
    ///
    /// # Errors
    ///
    /// The guest has stopped, or the framework refused.
    pub fn set_paused(&self, paused: bool) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            let (done, answer) = std::sync::mpsc::sync_channel(1);
            let gone = || "the guest has stopped".to_string();
            self.orders.send(LiveVzOrder::SetPaused(paused, done)).map_err(|_| gone())?;
            answer.recv().map_err(|_| gone())?
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(format!("no guest runs here to set paused to {paused}"))
        }
    }

    /// Show the running guest the directory `dir` as the entry `name` of its virtio-fs device [`BINDS_TAG`](fabric_schema::guest_rpc::BINDS_TAG). Fails if the guest was started without a virtual socket, and so without an agent to mount it.
    pub fn attach_dir(&self, name: &str, dir: SharedDir) -> Result<(), String> {
        self.change_dirs(|dirs| match dirs.insert(name.to_owned(), dir) {
            None => Ok(()),
            Some(_) => Err(format!("there is a share {name} already")),
        })
    }

    /// Take the entry `name` of that device away from the guest.
    pub fn detach_dir(&self, name: &str) -> Result<(), String> {
        self.change_dirs(|dirs| match dirs.remove(name) {
            Some(_) => Ok(()),
            None => Err(format!("there is no share {name}")),
        })
    }

    /// Apply `change` to the directories that the guest sees. They stay as they are if it fails.
    fn change_dirs(&self, change: impl FnOnce(&mut SharedDirs) -> Result<(), String>) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            let mut current = self.shared_dirs.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut dirs = current.clone();
            change(&mut dirs)?;
            let (done, applied) = std::sync::mpsc::sync_channel(1);
            let stopped = |_| "the VM is not running".to_string();
            self.orders.send(LiveVzOrder::ShowDirs(dirs.clone(), done)).map_err(|_| stopped(()))?;
            applied.recv().map_err(|_| stopped(()))??;
            *current = dirs;
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = change;
            Err("LiveVzVmHandle is only supported on macOS hosts".to_string())
        }
    }

    pub fn stop(&self) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            let _ = self.orders.send(LiveVzOrder::Stop);
            if let Ok(mut guard) = self.vm_thread.lock() {
                if let Some(handle) = guard.take() {
                    let _ = handle.join();
                }
            }
            let _ = std::fs::remove_file(&self.vsock_socket);
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(())
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for LiveVzVmHandle {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(target_os = "macos")]
fn nserror_string(err: &objc2_foundation::NSError) -> String {
    err.localizedDescription().to_string()
}

#[cfg(target_os = "macos")]
fn run_vz_completion<F>(queue: &dispatch2::DispatchQueue, op: F) -> Result<(), String>
where
    F: FnOnce(&block2::DynBlock<dyn Fn(*mut objc2_foundation::NSError)>) + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    queue.exec_async(move || {
        let block = block2::RcBlock::new(move |err: *mut objc2_foundation::NSError| {
            let res = if err.is_null() {
                Ok(())
            } else {
                // SAFETY: Apple completion handler passes valid non-null NSError* for call duration.
                let err_ref = unsafe { &*err };
                Err(nserror_string(err_ref))
            };
            let _ = tx.send(res);
        });
        op(&block);
    });
    rx.recv_timeout(Duration::from_secs(30))
        .map_err(|e| format!("VZ completion timed out: {e}"))?
}

#[cfg(target_os = "macos")]
fn boot_macos_vz(
    cfg: &VzVmConfig,
    save_state_path: Option<&std::path::Path>,
) -> Result<VzBootReport, String> {
    use std::io::Read;
    use std::os::fd::IntoRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use objc2::AnyThread;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2_foundation::{NSArray, NSFileHandle, NSString, NSURL};
    use objc2_virtualization::{
        VZBootLoader, VZDirectoryShare, VZDirectorySharingDeviceConfiguration,
        VZDiskImageStorageDeviceAttachment, VZEntropyDeviceConfiguration,
        VZFileHandleSerialPortAttachment, VZGenericPlatformConfiguration,
        VZGraphicsDeviceConfiguration, VZLinuxBootLoader, VZMACAddress,
        VZNATNetworkDeviceAttachment,
        VZNetworkDeviceAttachment,
        VZNetworkDeviceConfiguration, VZPlatformConfiguration, VZSerialPortAttachment,
        VZSerialPortConfiguration, VZSharedDirectory, VZSingleDirectoryShare,
        VZSocketDeviceConfiguration, VZStorageDeviceAttachment, VZStorageDeviceConfiguration,
        VZVirtioBlockDeviceConfiguration, VZVirtioConsoleDeviceSerialPortConfiguration,
        VZVirtioEntropyDeviceConfiguration, VZVirtioFileSystemDeviceConfiguration,
        VZVirtioGraphicsDeviceConfiguration, VZVirtioGraphicsScanoutConfiguration,
        VZVirtioNetworkDeviceConfiguration, VZVirtioSocketDeviceConfiguration, VZVirtualMachine,
        VZVirtualMachineConfiguration, VZVirtualMachineState,
    };

    if !self_is_supported_check() {
        return Err("Virtualization.framework is not supported on this Mac".into());
    }
    if !cfg.kernel_path.is_file() {
        return Err(format!(
            "missing kernel file: {}",
            cfg.kernel_path.display()
        ));
    }

    let started_at = Instant::now();
    let nested_supported = AppleVirtualizationDriver::is_nested_virtualization_supported();

    let (read_fd, write_fd) =
        rustix::pipe::pipe().map_err(|e| format!("create serial pipe: {e}"))?;

    let serial_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let reader_done = Arc::new(AtomicBool::new(false));
    let buf_clone = Arc::clone(&serial_buf);
    let done_clone = Arc::clone(&reader_done);
    let reader_handle = std::thread::spawn(move || {
        let mut f = std::fs::File::from(read_fd);
        let mut chunk = [0u8; 4096];
        loop {
            match f.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut guard) = buf_clone.lock() {
                        guard.extend_from_slice(&chunk[..n]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        done_clone.store(true, Ordering::Release);
    });

    // SAFETY: All Virtualization.framework builders are constructed inside an explicit autoreleasepool with valid Retained lifetimes, validated via validateWithError before instantiating VZVirtualMachine, and explicitly dropped inside the pool so write_fd closes without deadlocking the serial reader.
    let (rosetta_attached, final_state, snapshot_saved_bytes) =
        autoreleasepool(|_| -> Result<(bool, isize, Option<u64>), String> {
            unsafe {
                let kpath_str = NSString::from_str(&cfg.kernel_path.display().to_string());
                let kernel_url = NSURL::fileURLWithPath(&kpath_str);
                let bootloader =
                    VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &kernel_url);

                if let Some(initrd) = &cfg.initrd_path {
                    let ipath_str = NSString::from_str(&initrd.display().to_string());
                    let initrd_url = NSURL::fileURLWithPath(&ipath_str);
                    bootloader.setInitialRamdiskURL(Some(&initrd_url));
                }
                let cmdline_ns = NSString::from_str(&cfg.cmdline);
                bootloader.setCommandLine(&cmdline_ns);

                let platform = VZGenericPlatformConfiguration::new();
                if cfg.enable_nested_virt && nested_supported {
                    platform.setNestedVirtualizationEnabled(true);
                }

                let vm_cfg = VZVirtualMachineConfiguration::new();
                let boot_super: Retained<VZBootLoader> = Retained::into_super(bootloader);
                let plat_super: Retained<VZPlatformConfiguration> = Retained::into_super(platform);
                vm_cfg.setBootLoader(Some(&boot_super));
                vm_cfg.setPlatform(&plat_super);

                let min_cpu = VZVirtualMachineConfiguration::minimumAllowedCPUCount();
                let max_cpu = VZVirtualMachineConfiguration::maximumAllowedCPUCount();
                let vcpus = usize::try_from(cfg.vcpus.max(1))
                    .unwrap_or(1)
                    .clamp(min_cpu, max_cpu);
                vm_cfg.setCPUCount(vcpus);

                let min_mem = VZVirtualMachineConfiguration::minimumAllowedMemorySize();
                let max_mem = VZVirtualMachineConfiguration::maximumAllowedMemorySize();
                let mem = cfg.memory_bytes.clamp(min_mem, max_mem);
                vm_cfg.setMemorySize(mem);

                let write_handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                    NSFileHandle::alloc(),
                    write_fd.into_raw_fd(),
                    true,
                );
                let serial_attach = VZFileHandleSerialPortAttachment::
                    initWithFileHandleForReading_fileHandleForWriting(
                        VZFileHandleSerialPortAttachment::alloc(),
                        None,
                        Some(&write_handle),
                    );
                let serial_port = VZVirtioConsoleDeviceSerialPortConfiguration::new();
                let attach_super: Retained<VZSerialPortAttachment> =
                    Retained::into_super(serial_attach);
                serial_port.setAttachment(Some(&attach_super));
                let serial_super: Retained<VZSerialPortConfiguration> =
                    Retained::into_super(serial_port);
                let serial_arr = NSArray::from_retained_slice(&[serial_super]);
                vm_cfg.setSerialPorts(&serial_arr);

                let entropy = VZVirtioEntropyDeviceConfiguration::new();
                let entropy_super: Retained<VZEntropyDeviceConfiguration> =
                    Retained::into_super(entropy);
                let entropy_arr = NSArray::from_retained_slice(&[entropy_super]);
                vm_cfg.setEntropyDevices(&entropy_arr);

                if cfg.enable_vsock {
                    let vsock = VZVirtioSocketDeviceConfiguration::new();
                    let vsock_super: Retained<VZSocketDeviceConfiguration> =
                        Retained::into_super(vsock);
                    let vsock_arr = NSArray::from_retained_slice(&[vsock_super]);
                    vm_cfg.setSocketDevices(&vsock_arr);
                }

                if cfg.enable_net {
                    let net_dev = VZVirtioNetworkDeviceConfiguration::new();
                    if let Some(ref mac_str) = cfg.mac_address {
                        if let Some(mac) = VZMACAddress::initWithString(
                            VZMACAddress::alloc(),
                            &NSString::from_str(mac_str),
                        ) {
                            net_dev.setMACAddress(&mac);
                        }
                    }
                    let nat_attach = VZNATNetworkDeviceAttachment::new();
                    let attach_super: Retained<VZNetworkDeviceAttachment> =
                        Retained::into_super(nat_attach);
                    net_dev.setAttachment(Some(&attach_super));
                    let net_super: Retained<VZNetworkDeviceConfiguration> =
                        Retained::into_super(net_dev);
                    let net_arr = NSArray::from_retained_slice(&[net_super]);
                    vm_cfg.setNetworkDevices(&net_arr);
                }

                if cfg.enable_gpu {
                    let gfx_dev = VZVirtioGraphicsDeviceConfiguration::new();
                    let scanout = VZVirtioGraphicsScanoutConfiguration::
                        initWithWidthInPixels_heightInPixels(
                            VZVirtioGraphicsScanoutConfiguration::alloc(),
                            1280,
                            720,
                        );
                    let scanout_arr = NSArray::from_retained_slice(&[scanout]);
                    gfx_dev.setScanouts(&scanout_arr);
                    let gfx_super: Retained<VZGraphicsDeviceConfiguration> =
                        Retained::into_super(gfx_dev);
                    let gfx_arr = NSArray::from_retained_slice(&[gfx_super]);
                    vm_cfg.setGraphicsDevices(&gfx_arr);
                }

                let mut dir_devs: Vec<Retained<VZDirectorySharingDeviceConfiguration>> = Vec::new();
                for (tag, host_dir, read_only) in &cfg.virtiofs_shares {
                    let url = NSURL::fileURLWithPath_isDirectory(
                        &NSString::from_str(&host_dir.display().to_string()),
                        true,
                    );
                    let shared = VZSharedDirectory::initWithURL_readOnly(
                        VZSharedDirectory::alloc(),
                        &url,
                        *read_only,
                    );
                    let share = VZSingleDirectoryShare::initWithDirectory(
                        VZSingleDirectoryShare::alloc(),
                        &shared,
                    );
                    let share_super: Retained<VZDirectoryShare> = Retained::into_super(share);
                    let dev = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                        VZVirtioFileSystemDeviceConfiguration::alloc(),
                        &NSString::from_str(tag),
                    );
                    dev.setShare(Some(&share_super));
                    dir_devs.push(Retained::into_super(dev));
                }

                #[cfg(target_arch = "aarch64")]
                let rosetta_attached = {
                    use objc2_virtualization::{
                        VZLinuxRosettaAvailability, VZLinuxRosettaDirectoryShare,
                    };
                    if cfg.enable_rosetta
                        && VZLinuxRosettaDirectoryShare::availability()
                            == VZLinuxRosettaAvailability::Installed
                    {
                        if let Ok(rosetta) = VZLinuxRosettaDirectoryShare::initWithError(
                            VZLinuxRosettaDirectoryShare::alloc(),
                        ) {
                            let share_super: Retained<VZDirectoryShare> =
                                Retained::into_super(rosetta);
                            let dev = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                                VZVirtioFileSystemDeviceConfiguration::alloc(),
                                &NSString::from_str("rosetta"),
                            );
                            dev.setShare(Some(&share_super));
                            dir_devs.push(Retained::into_super(dev));
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                #[cfg(not(target_arch = "aarch64"))]
                let rosetta_attached = false;
                if !dir_devs.is_empty() {
                    let arr = NSArray::from_retained_slice(&dir_devs);
                    vm_cfg.setDirectorySharingDevices(&arr);
                }

                if !cfg.disk_images.is_empty() {
                    let mut storage_devs: Vec<Retained<VZStorageDeviceConfiguration>> = Vec::new();
                    for (img_path, read_only) in &cfg.disk_images {
                        let url = NSURL::fileURLWithPath(&NSString::from_str(
                            &img_path.display().to_string(),
                        ));
                        let attach = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                            VZDiskImageStorageDeviceAttachment::alloc(),
                            &url,
                            *read_only,
                        )
                        .map_err(|e| {
                            format!(
                                "disk attachment {}: {}",
                                img_path.display(),
                                nserror_string(&e)
                            )
                        })?;
                        let attach_super: Retained<VZStorageDeviceAttachment> =
                            Retained::into_super(attach);
                        let blk = VZVirtioBlockDeviceConfiguration::initWithAttachment(
                            VZVirtioBlockDeviceConfiguration::alloc(),
                            &attach_super,
                        );
                        storage_devs.push(Retained::into_super(blk));
                    }
                    let arr = NSArray::from_retained_slice(&storage_devs);
                    vm_cfg.setStorageDevices(&arr);
                }

                vm_cfg.validateWithError().map_err(|e| {
                    format!("VZ config validation failed: {}", nserror_string(&e))
                })?;

                let queue = dispatch2::DispatchQueue::new("dev.exadev.fabric.vz", None);
                let vm = Arc::new(SendSyncVm(VZVirtualMachine::initWithConfiguration_queue(
                    VZVirtualMachine::alloc(),
                    &vm_cfg,
                    &queue,
                )));

                let vm_start = Arc::clone(&vm);
                run_vz_completion(&queue, move |blk| {
                    vm_start.0.startWithCompletionHandler(blk);
                })?;

                let deadline = Instant::now() + Duration::from_secs(cfg.timeout_secs.max(5));
                let mut final_state = VZVirtualMachineState::Running.0;
                let mut snapshot_saved_bytes = None;
                let mut snapshot_done = save_state_path.is_none();

                while Instant::now() < deadline {
                    let vm_poll = Arc::clone(&vm);
                    let (st_tx, st_rx) = std::sync::mpsc::sync_channel::<isize>(1);
                    queue.exec_sync(|| {
                        let _ = st_tx.send(vm_poll.0.state().0);
                    });
                    final_state = st_rx.recv().unwrap_or(final_state);

                    if final_state == VZVirtualMachineState::Stopped.0
                        || final_state == VZVirtualMachineState::Error.0
                    {
                        break;
                    }

                    if !snapshot_done && final_state == VZVirtualMachineState::Running.0 {
                        if let Some(save_path) = save_state_path {
                            snapshot_done = true;
                            let vm_pause = Arc::clone(&vm);
                            if run_vz_completion(&queue, move |blk| {
                                vm_pause.0.pauseWithCompletionHandler(blk);
                            })
                            .is_ok()
                            {
                                let save_owned = save_path.to_path_buf();
                                let vm_save = Arc::clone(&vm);
                                let _ = run_vz_completion(&queue, move |blk| {
                                    let url = NSURL::fileURLWithPath(&NSString::from_str(
                                        &save_owned.display().to_string(),
                                    ));
                                    vm_save
                                        .0
                                        .saveMachineStateToURL_completionHandler(&url, blk);
                                });
                                if let Ok(meta) = std::fs::metadata(save_path) {
                                    snapshot_saved_bytes = Some(meta.len());
                                }
                                let vm_res = Arc::clone(&vm);
                                let _ = run_vz_completion(&queue, move |blk| {
                                    vm_res.0.resumeWithCompletionHandler(blk);
                                });
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }

                if final_state != VZVirtualMachineState::Stopped.0 {
                    let vm_stop = Arc::clone(&vm);
                    let _ = run_vz_completion(&queue, move |blk| {
                        vm_stop.0.stopWithCompletionHandler(blk);
                    });
                }

                drop(vm);
                drop(queue);
                drop(vm_cfg);
                drop(serial_arr);
                drop(write_handle);

                Ok((rosetta_attached, final_state, snapshot_saved_bytes))
            }
        })?;

    let drain_deadline = Instant::now() + Duration::from_secs(1);
    while !reader_done.load(Ordering::Acquire) && Instant::now() < drain_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if reader_done.load(Ordering::Acquire) {
        let _ = reader_handle.join();
    }
    let serial_output = serial_buf
        .lock()
        .map(|g| String::from_utf8_lossy(&g).into_owned())
        .unwrap_or_default();

    Ok(VzBootReport {
        started: true,
        nested_virtualization_supported: nested_supported,
        rosetta_attached,
        final_state: i64::try_from(final_state).unwrap_or(-1),
        boot_duration_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
        serial_output,
        snapshot_saved_bytes,
    })
}

#[cfg(target_os = "macos")]
fn self_is_supported_check() -> bool {
    AppleVirtualizationDriver::is_supported()
}

#[cfg(target_os = "macos")]
struct SendSyncVm(objc2::rc::Retained<objc2_virtualization::VZVirtualMachine>);

// SAFETY: VZVirtualMachine methods are strictly dispatched onto its dedicated DispatchQueue.
#[cfg(target_os = "macos")]
unsafe impl Send for SendSyncVm {}
#[cfg(target_os = "macos")]
unsafe impl Sync for SendSyncVm {}

#[cfg(target_os = "macos")]
struct SendSyncSocketDevice(objc2::rc::Retained<objc2_virtualization::VZVirtioSocketDevice>);

// SAFETY: VZVirtioSocketDevice calls are strictly dispatched onto its VM's DispatchQueue.
#[cfg(target_os = "macos")]
unsafe impl Send for SendSyncSocketDevice {}
#[cfg(target_os = "macos")]
unsafe impl Sync for SendSyncSocketDevice {}

#[cfg(target_os = "macos")]
struct SendSyncSocketConn(objc2::rc::Retained<objc2_virtualization::VZVirtioSocketConnection>);

// SAFETY: Connection retains the Objective-C object alive until duped UnixStream fds finish I/O.
#[cfg(target_os = "macos")]
unsafe impl Send for SendSyncSocketConn {}
#[cfg(target_os = "macos")]
unsafe impl Sync for SendSyncSocketConn {}

#[cfg(target_os = "macos")]
fn bridge_vz_conn_to_unix(
    conn: SendSyncSocketConn,
    mut host_stream: std::os::unix::net::UnixStream,
) {
    use std::io;
    use std::os::fd::BorrowedFd;
    use std::os::unix::net::UnixStream;

    // SAFETY: conn is retained for the entire scope of both copy threads, so fileDescriptor() stays valid.
    let raw_fd = unsafe { conn.0.fileDescriptor() };
    if raw_fd < 0 {
        return;
    }
    let duped = match rustix::io::dup(unsafe { BorrowedFd::borrow_raw(raw_fd) }) {
        Ok(fd) => fd,
        Err(_) => return,
    };
    let mut guest_r = UnixStream::from(duped);
    let mut guest_w = match guest_r.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut host_w = match host_stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let t1 = std::thread::spawn(move || {
        let _ = io::copy(&mut guest_r, &mut host_w);
        let _ = host_w.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut host_stream, &mut guest_w);
    let _ = guest_w.shutdown(std::net::Shutdown::Write);
    let _ = t1.join();
    drop(conn);
}

/// Have the virtio-fs device `BINDS_TAG` of `vm` show `dirs`.
#[cfg(target_os = "macos")]
fn show_dirs(vm: &SendSyncVm, queue: &dispatch2::DispatchQueue, dirs: &SharedDirs) -> Result<(), String> {
    use fabric_schema::guest_rpc::BINDS_TAG;
    use objc2::AnyThread;
    use objc2_foundation::{NSDictionary, NSString, NSURL};
    use objc2_virtualization::{VZMultipleDirectoryShare, VZSharedDirectory, VZVirtioFileSystemDevice};

    let mut shown = Err(format!("the VM has no virtio-fs device {BINDS_TAG}"));
    queue.exec_sync(|| {
        // SAFETY: this runs on the queue of the VM, as its devices require. The names are those of files, and the objects are retained by the ones they are given to.
        unsafe {
            let device = vm.0.directorySharingDevices().iter().find_map(|device| {
                let device = device.downcast::<VZVirtioFileSystemDevice>().ok()?;
                (device.tag().to_string() == BINDS_TAG).then_some(device)
            });
            let Some(device) = device else { return };
            let names: Vec<_> = dirs.keys().map(|name| NSString::from_str(name)).collect();
            let sources: Vec<_> = dirs
                .values()
                .map(|dir| {
                    let path = NSString::from_str(&dir.source.display().to_string());
                    let url = NSURL::fileURLWithPath_isDirectory(&path, true);
                    VZSharedDirectory::initWithURL_readOnly(VZSharedDirectory::alloc(), &url, dir.read_only)
                })
                .collect();
            let names: Vec<&NSString> = names.iter().map(|name| &**name).collect();
            let share = VZMultipleDirectoryShare::initWithDirectories(
                VZMultipleDirectoryShare::alloc(),
                &NSDictionary::from_retained_objects(&names, &sources),
            );
            device.setShare(Some(&share));
            shown = Ok(());
        }
    });
    shown
}

#[cfg(target_os = "macos")]
fn start_live_macos_vz(
    cfg: &VzVmConfig,
    vsock_unix_socket: &std::path::Path,
    guest_to_host_ports: &[u32],
) -> Result<LiveVzVmHandle, String> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};

    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
    use objc2::{AnyThread, DefinedClass, define_class, msg_send};
    use objc2_foundation::{NSArray, NSFileHandle, NSString, NSURL};
    use objc2_virtualization::{
        VZBootLoader, VZDirectoryShare, VZDirectorySharingDeviceConfiguration,
        VZDiskImageStorageDeviceAttachment, VZEntropyDeviceConfiguration,
        VZFileHandleSerialPortAttachment, VZGenericPlatformConfiguration,
        VZGraphicsDeviceConfiguration, VZLinuxBootLoader, VZMACAddress,
        VZMultipleDirectoryShare, VZNATNetworkDeviceAttachment,
        VZNetworkDeviceAttachment,
        VZNetworkDeviceConfiguration, VZPlatformConfiguration, VZSerialPortAttachment,
        VZSerialPortConfiguration, VZSharedDirectory, VZSingleDirectoryShare,
        VZSocketDeviceConfiguration, VZStorageDeviceAttachment, VZStorageDeviceConfiguration,
        VZVirtioBlockDeviceConfiguration, VZVirtioConsoleDeviceSerialPortConfiguration,
        VZVirtioEntropyDeviceConfiguration, VZVirtioFileSystemDeviceConfiguration,
        VZVirtioGraphicsDeviceConfiguration, VZVirtioGraphicsScanoutConfiguration,
        VZVirtioNetworkDeviceConfiguration, VZVirtioSocketConnection, VZVirtioSocketDevice,
        VZVirtioSocketDeviceConfiguration, VZVirtioSocketListener,
        VZVirtioSocketListenerDelegate, VZVirtualMachine, VZVirtualMachineConfiguration,
        VZVirtualMachineState,
    };

    struct ListenerIvars {
        target_unix: PathBuf,
    }

    define_class!(
        #[unsafe(super(NSObject))]
        #[ivars = ListenerIvars]
        struct FabricVzVsockListenerDelegate;

        unsafe impl NSObjectProtocol for FabricVzVsockListenerDelegate {}

        unsafe impl VZVirtioSocketListenerDelegate for FabricVzVsockListenerDelegate {
            #[unsafe(method(listener:shouldAcceptNewConnection:fromSocketDevice:))]
            fn listener_should_accept(
                &self,
                _listener: &VZVirtioSocketListener,
                connection: &VZVirtioSocketConnection,
                _socket_device: &VZVirtioSocketDevice,
            ) -> bool {
                let target = self.ivars().target_unix.clone();
                let Ok(host_stream) = UnixStream::connect(&target) else {
                    return false.into();
                };
                // SAFETY: retaining the connection object keeps its fd open across the bridge threads.
                let retained = unsafe { Retained::retain(connection as *const VZVirtioSocketConnection as *mut VZVirtioSocketConnection) };
                let Some(conn_ret) = retained else {
                    return false.into();
                };
                let conn_wrap = SendSyncSocketConn(conn_ret);
                std::thread::spawn(move || {
                    bridge_vz_conn_to_unix(conn_wrap, host_stream);
                });
                true
            }
        }
    );

    if !self_is_supported_check() {
        return Err("Virtualization.framework is not supported on this Mac".into());
    }
    if !cfg.kernel_path.is_file() {
        return Err(format!(
            "missing kernel file: {}",
            cfg.kernel_path.display()
        ));
    }

    if let Some(parent) = vsock_unix_socket.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir vsock parent {}: {e}", parent.display()))?;
    }
    let _ = std::fs::remove_file(vsock_unix_socket);
    let host_listener = UnixListener::bind(vsock_unix_socket)
        .map_err(|e| format!("bind vsock proxy {}: {e}", vsock_unix_socket.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(vsock_unix_socket, std::fs::Permissions::from_mode(0o600));
    }
    let _ = host_listener.set_nonblocking(true);

    let (read_fd, write_fd) =
        rustix::pipe::pipe().map_err(|e| format!("create serial pipe: {e}"))?;
    let serial_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let buf_clone = Arc::clone(&serial_buf);
    let _reader = std::thread::spawn(move || {
        let mut f = std::fs::File::from(read_fd);
        let mut chunk = [0u8; 4096];
        loop {
            match f.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut g) = buf_clone.lock() {
                        if g.len() < 1_048_576 {
                            g.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });

    let cfg_owned = cfg.clone();
    let vsock_sock_owned = vsock_unix_socket.to_path_buf();
    let g2h_ports = guest_to_host_ports.to_vec();
    let running = Arc::new(AtomicBool::new(false));
    let running_thr = Arc::clone(&running);
    let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
    let (orders, orders_rx) = mpsc::channel::<LiveVzOrder>();
    let nested_supported = AppleVirtualizationDriver::is_nested_virtualization_supported();

    let vm_thread = std::thread::spawn(move || {
        let res = autoreleasepool(|_| -> Result<(), String> {
            // SAFETY: Constructed inside an explicit autoreleasepool and retained until stop.
            unsafe {
                let kpath_str = NSString::from_str(&cfg_owned.kernel_path.display().to_string());
                let kernel_url = NSURL::fileURLWithPath(&kpath_str);
                let bootloader =
                    VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &kernel_url);
                if let Some(initrd) = &cfg_owned.initrd_path {
                    let ipath_str = NSString::from_str(&initrd.display().to_string());
                    let initrd_url = NSURL::fileURLWithPath(&ipath_str);
                    bootloader.setInitialRamdiskURL(Some(&initrd_url));
                }
                bootloader.setCommandLine(&NSString::from_str(&cfg_owned.cmdline));

                let platform = VZGenericPlatformConfiguration::new();
                if cfg_owned.enable_nested_virt && nested_supported {
                    platform.setNestedVirtualizationEnabled(true);
                }

                let vm_cfg = VZVirtualMachineConfiguration::new();
                let boot_super: Retained<VZBootLoader> = Retained::into_super(bootloader);
                let plat_super: Retained<VZPlatformConfiguration> = Retained::into_super(platform);
                vm_cfg.setBootLoader(Some(&boot_super));
                vm_cfg.setPlatform(&plat_super);

                let vcpus = usize::try_from(cfg_owned.vcpus.max(1))
                    .unwrap_or(1)
                    .clamp(
                        VZVirtualMachineConfiguration::minimumAllowedCPUCount(),
                        VZVirtualMachineConfiguration::maximumAllowedCPUCount(),
                    );
                vm_cfg.setCPUCount(vcpus);
                let mem = cfg_owned.memory_bytes.clamp(
                    VZVirtualMachineConfiguration::minimumAllowedMemorySize(),
                    VZVirtualMachineConfiguration::maximumAllowedMemorySize(),
                );
                vm_cfg.setMemorySize(mem);

                let write_handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                    NSFileHandle::alloc(),
                    write_fd.into_raw_fd(),
                    true,
                );
                let serial_attach = VZFileHandleSerialPortAttachment::
                    initWithFileHandleForReading_fileHandleForWriting(
                        VZFileHandleSerialPortAttachment::alloc(),
                        None,
                        Some(&write_handle),
                    );
                let serial_port = VZVirtioConsoleDeviceSerialPortConfiguration::new();
                let attach_super: Retained<VZSerialPortAttachment> =
                    Retained::into_super(serial_attach);
                serial_port.setAttachment(Some(&attach_super));
                let serial_super: Retained<VZSerialPortConfiguration> =
                    Retained::into_super(serial_port);
                let serial_arr = NSArray::from_retained_slice(&[serial_super]);
                vm_cfg.setSerialPorts(&serial_arr);

                let entropy = VZVirtioEntropyDeviceConfiguration::new();
                let entropy_super: Retained<VZEntropyDeviceConfiguration> =
                    Retained::into_super(entropy);
                let entropy_arr = NSArray::from_retained_slice(&[entropy_super]);
                vm_cfg.setEntropyDevices(&entropy_arr);

                if cfg_owned.enable_vsock {
                    let vsock_cfg = VZVirtioSocketDeviceConfiguration::new();
                    let vsock_super: Retained<VZSocketDeviceConfiguration> =
                        Retained::into_super(vsock_cfg);
                    let vsock_arr = NSArray::from_retained_slice(&[vsock_super]);
                    vm_cfg.setSocketDevices(&vsock_arr);
                }

                if cfg_owned.enable_net {
                    let net_dev = VZVirtioNetworkDeviceConfiguration::new();
                    if let Some(ref mac_str) = cfg_owned.mac_address {
                        if let Some(mac) = VZMACAddress::initWithString(
                            VZMACAddress::alloc(),
                            &NSString::from_str(mac_str),
                        ) {
                            net_dev.setMACAddress(&mac);
                        }
                    }
                    let nat_attach = VZNATNetworkDeviceAttachment::new();
                    let attach_super: Retained<VZNetworkDeviceAttachment> =
                        Retained::into_super(nat_attach);
                    net_dev.setAttachment(Some(&attach_super));
                    let net_super: Retained<VZNetworkDeviceConfiguration> =
                        Retained::into_super(net_dev);
                    let net_arr = NSArray::from_retained_slice(&[net_super]);
                    vm_cfg.setNetworkDevices(&net_arr);
                }

                if cfg_owned.enable_gpu {
                    let gfx_dev = VZVirtioGraphicsDeviceConfiguration::new();
                    let scanout = VZVirtioGraphicsScanoutConfiguration::
                        initWithWidthInPixels_heightInPixels(
                            VZVirtioGraphicsScanoutConfiguration::alloc(),
                            1280,
                            720,
                        );
                    let scanout_arr = NSArray::from_retained_slice(&[scanout]);
                    gfx_dev.setScanouts(&scanout_arr);
                    let gfx_super: Retained<VZGraphicsDeviceConfiguration> =
                        Retained::into_super(gfx_dev);
                    let gfx_arr = NSArray::from_retained_slice(&[gfx_super]);
                    vm_cfg.setGraphicsDevices(&gfx_arr);
                }

                let mut dir_devs: Vec<Retained<VZDirectorySharingDeviceConfiguration>> = Vec::new();
                for (tag, host_dir, read_only) in &cfg_owned.virtiofs_shares {
                    let url = NSURL::fileURLWithPath_isDirectory(
                        &NSString::from_str(&host_dir.display().to_string()),
                        true,
                    );
                    let shared = VZSharedDirectory::initWithURL_readOnly(
                        VZSharedDirectory::alloc(),
                        &url,
                        *read_only,
                    );
                    let share = VZSingleDirectoryShare::initWithDirectory(
                        VZSingleDirectoryShare::alloc(),
                        &shared,
                    );
                    let share_super: Retained<VZDirectoryShare> = Retained::into_super(share);
                    let dev = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                        VZVirtioFileSystemDeviceConfiguration::alloc(),
                        &NSString::from_str(tag),
                    );
                    dev.setShare(Some(&share_super));
                    dir_devs.push(Retained::into_super(dev));
                }
                // A device cannot be plugged in later, but what this one shows can change. Only a guest with an agent can mount that.
                if cfg_owned.enable_vsock {
                    let share = VZMultipleDirectoryShare::init(VZMultipleDirectoryShare::alloc());
                    let dev = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                        VZVirtioFileSystemDeviceConfiguration::alloc(),
                        &NSString::from_str(fabric_schema::guest_rpc::BINDS_TAG),
                    );
                    dev.setShare(Some(&share));
                    dir_devs.push(Retained::into_super(dev));
                }
                #[cfg(target_arch = "aarch64")]
                {
                    use objc2_virtualization::{
                        VZLinuxRosettaAvailability, VZLinuxRosettaDirectoryShare,
                    };
                    if cfg_owned.enable_rosetta
                        && VZLinuxRosettaDirectoryShare::availability()
                            == VZLinuxRosettaAvailability::Installed
                    {
                        if let Ok(rosetta) = VZLinuxRosettaDirectoryShare::initWithError(
                            VZLinuxRosettaDirectoryShare::alloc(),
                        ) {
                            let share_super: Retained<VZDirectoryShare> =
                                Retained::into_super(rosetta);
                            let dev = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                                VZVirtioFileSystemDeviceConfiguration::alloc(),
                                &NSString::from_str("rosetta"),
                            );
                            dev.setShare(Some(&share_super));
                            dir_devs.push(Retained::into_super(dev));
                        }
                    }
                }
                if !dir_devs.is_empty() {
                    let arr = NSArray::from_retained_slice(&dir_devs);
                    vm_cfg.setDirectorySharingDevices(&arr);
                }

                if !cfg_owned.disk_images.is_empty() {
                    let mut storage_devs: Vec<Retained<VZStorageDeviceConfiguration>> = Vec::new();
                    for (img_path, read_only) in &cfg_owned.disk_images {
                        let url = NSURL::fileURLWithPath(&NSString::from_str(
                            &img_path.display().to_string(),
                        ));
                        let attach = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                            VZDiskImageStorageDeviceAttachment::alloc(),
                            &url,
                            *read_only,
                        )
                        .map_err(|e| {
                            format!("disk attachment {}: {}", img_path.display(), nserror_string(&e))
                        })?;
                        let attach_super: Retained<VZStorageDeviceAttachment> =
                            Retained::into_super(attach);
                        let blk = VZVirtioBlockDeviceConfiguration::initWithAttachment(
                            VZVirtioBlockDeviceConfiguration::alloc(),
                            &attach_super,
                        );
                        storage_devs.push(Retained::into_super(blk));
                    }
                    let arr = NSArray::from_retained_slice(&storage_devs);
                    vm_cfg.setStorageDevices(&arr);
                }

                vm_cfg.validateWithError().map_err(|e| {
                    format!("VZ live config validation failed: {}", nserror_string(&e))
                })?;

                let queue = dispatch2::DispatchQueue::new("dev.exadev.fabric.vz.live", None);
                let vm = Arc::new(SendSyncVm(VZVirtualMachine::initWithConfiguration_queue(
                    VZVirtualMachine::alloc(),
                    &vm_cfg,
                    &queue,
                )));

                let vm_start = Arc::clone(&vm);
                run_vz_completion(&queue, move |blk| {
                    vm_start.0.startWithCompletionHandler(blk);
                })?;

                let mut retained_listeners: Vec<(
                    Retained<VZVirtioSocketListener>,
                    Retained<FabricVzVsockListenerDelegate>,
                )> = Vec::new();
                let sock_dev: Option<Arc<SendSyncSocketDevice>> = if cfg_owned.enable_vsock {
                    // Retrieve VZVirtioSocketDevice on the VM queue.
                    let vm_dev = Arc::clone(&vm);
                    let (dev_tx, dev_rx) = mpsc::sync_channel::<Option<SendSyncSocketDevice>>(1);
                    queue.exec_sync(|| {
                        let arr = vm_dev.0.socketDevices();
                        let found = arr.firstObject().and_then(|d| {
                            Retained::downcast::<VZVirtioSocketDevice>(d).ok()
                        });
                        let _ = dev_tx.send(found.map(SendSyncSocketDevice));
                    });
                    let dev = Arc::new(
                        dev_rx
                            .recv()
                            .ok()
                            .flatten()
                            .ok_or_else(|| "VZVirtioSocketDevice missing after VM start".to_string())?,
                    );

                    // Register guest->host port listeners on VZVirtioSocketDevice.
                    for &port in &g2h_ports {
                        let target_unix =
                            PathBuf::from(format!("{}_{}", vsock_sock_owned.display(), port));
                        let delegate_alloc = FabricVzVsockListenerDelegate::alloc()
                            .set_ivars(ListenerIvars { target_unix });
                        let delegate: Retained<FabricVzVsockListenerDelegate> =
                            msg_send![super(delegate_alloc), init];
                        let listener = VZVirtioSocketListener::new();
                        let proto = ProtocolObject::from_ref(&*delegate);
                        listener.setDelegate(Some(proto));
                        let dev_reg = Arc::clone(&dev);
                        let listener_ptr = Retained::as_ptr(&listener) as usize;
                        queue.exec_sync(|| {
                            let lref = &*(listener_ptr as *const VZVirtioSocketListener);
                            dev_reg.0.setSocketListener_forPort(lref, port);
                        });
                        retained_listeners.push((listener, delegate));
                    }
                    Some(dev)
                } else {
                    None
                };

                running_thr.store(true, Ordering::Release);
                let _ = ready_tx.send(Ok(()));

                // Proxy host->guest CONNECT <port>\n requests until stop signal or VM exit.
                loop {
                    match orders_rx.try_recv() {
                        Ok(LiveVzOrder::Stop) => break,
                        Ok(LiveVzOrder::SetPaused(paused, done)) => {
                            let vm_set = Arc::clone(&vm);
                            let result = run_vz_completion(&queue, move |blk| {
                                if paused {
                                    vm_set.0.pauseWithCompletionHandler(blk);
                                } else {
                                    vm_set.0.resumeWithCompletionHandler(blk);
                                }
                            });
                            let _ = done.send(result);
                        }
                        Ok(LiveVzOrder::ShowDirs(dirs, done)) => {
                            let _ = done.send(show_dirs(&vm, &queue, &dirs));
                        }
                        Err(_) => {}
                    }
                    if let Some(ref sock_dev_ref) = sock_dev {
                        match host_listener.accept() {
                            Ok((stream, _)) => {
                                let _ = stream.set_nonblocking(false);
                                let dev_conn = Arc::clone(sock_dev_ref);
                                let q_conn = queue.clone();
                                std::thread::spawn(move || {
                                    let mut reader = BufReader::new(match stream.try_clone() {
                                        Ok(s) => s,
                                        Err(_) => return,
                                    });
                                    let mut line = String::new();
                                    if reader.read_line(&mut line).is_err() {
                                        return;
                                    }
                                    let Some(port_str) = line.trim().strip_prefix("CONNECT ") else {
                                        return;
                                    };
                                    let Ok(port) = port_str.trim().parse::<u32>() else {
                                        return;
                                    };
                                    let (c_tx, c_rx) =
                                        mpsc::sync_channel::<Result<SendSyncSocketConn, String>>(1);
                                    q_conn.exec_async(move || {
                                        let blk = block2::RcBlock::new(
                                            move |conn: *mut VZVirtioSocketConnection,
                                                  err: *mut objc2_foundation::NSError| {
                                                if !err.is_null() {
                                                    let _ = c_tx.send(Err(nserror_string(&*err)));
                                                } else if let Some(ret) = Retained::retain(conn) {
                                                    let _ = c_tx.send(Ok(SendSyncSocketConn(ret)));
                                                } else {
                                                    let _ = c_tx.send(Err("null vsock conn".into()));
                                                }
                                            },
                                        );
                                        dev_conn.0.connectToPort_completionHandler(port, &blk);
                                    });
                                    let mut client = stream;
                                    match c_rx.recv_timeout(Duration::from_secs(5)) {
                                        Ok(Ok(vz_conn)) => {
                                            if client.write_all(b"OK 0\n").is_err()
                                                || client.flush().is_err()
                                            {
                                                return;
                                            }
                                            bridge_vz_conn_to_unix(vz_conn, client);
                                        }
                                        Ok(Err(e)) => {
                                            let _ = client.write_all(format!("ERR {e}\n").as_bytes());
                                        }
                                        Err(_) => {
                                            let _ = client.write_all(b"ERR timeout\n");
                                        }
                                    }
                                });
                                continue;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(_) => {
                                std::thread::sleep(Duration::from_millis(20));
                                continue;
                            }
                        }
                    }
                    let vm_poll = Arc::clone(&vm);
                    let (st_tx, st_rx) = mpsc::sync_channel::<isize>(1);
                    queue.exec_sync(|| {
                        let _ = st_tx.send(vm_poll.0.state().0);
                    });
                    if let Ok(st) = st_rx.recv() {
                        if st == VZVirtualMachineState::Stopped.0
                            || st == VZVirtualMachineState::Error.0
                        {
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }

                running_thr.store(false, Ordering::Release);
                if let Some(ref sock_dev_ref) = sock_dev {
                    for &port in &g2h_ports {
                        let dev_rm = Arc::clone(sock_dev_ref);
                        queue.exec_sync(|| {
                            dev_rm.0.removeSocketListenerForPort(port);
                        });
                    }
                }
                let vm_stop = Arc::clone(&vm);
                let _ = run_vz_completion(&queue, move |blk| {
                    vm_stop.0.stopWithCompletionHandler(blk);
                });
                drop(retained_listeners);
                drop(sock_dev);
                drop(vm);
                drop(queue);
                drop(vm_cfg);
                drop(serial_arr);
                drop(write_handle);
                Ok(())
            }
        });

        running_thr.store(false, Ordering::Release);
        let _ = std::fs::remove_file(&vsock_sock_owned);
        if let Err(e) = res {
            let _ = ready_tx.send(Err(e));
        }
    });

    match ready_rx.recv_timeout(Duration::from_secs(30)) {
        Ok(Ok(())) => Ok(LiveVzVmHandle {
            vsock_socket: vsock_unix_socket.to_path_buf(),
            shared_dirs: Mutex::default(),
            serial_buf,
            running,
            orders,
            vm_thread: Mutex::new(Some(vm_thread)),
        }),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(format!("timed out waiting for VZ live VM startup: {e}")),
    }
}
