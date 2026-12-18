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
        VZLinuxBootLoader, VZLinuxRosettaAvailability, VZLinuxRosettaDirectoryShare,
        VZPlatformConfiguration, VZSerialPortAttachment, VZSerialPortConfiguration,
        VZSharedDirectory, VZSingleDirectoryShare, VZSocketDeviceConfiguration,
        VZStorageDeviceAttachment, VZStorageDeviceConfiguration,
        VZVirtioBlockDeviceConfiguration, VZVirtioConsoleDeviceSerialPortConfiguration,
        VZVirtioEntropyDeviceConfiguration, VZVirtioFileSystemDeviceConfiguration,
        VZVirtioSocketDeviceConfiguration, VZVirtualMachine, VZVirtualMachineConfiguration,
        VZVirtualMachineState,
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

                let mut rosetta_attached = false;
                if cfg.enable_rosetta
                    && VZLinuxRosettaDirectoryShare::availability()
                        == VZLinuxRosettaAvailability::Installed
                {
                    if let Ok(rosetta) = VZLinuxRosettaDirectoryShare::initWithError(
                        VZLinuxRosettaDirectoryShare::alloc(),
                    ) {
                        let share_super: Retained<VZDirectoryShare> = Retained::into_super(rosetta);
                        let dev = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                            VZVirtioFileSystemDeviceConfiguration::alloc(),
                            &NSString::from_str("rosetta"),
                        );
                        dev.setShare(Some(&share_super));
                        dir_devs.push(Retained::into_super(dev));
                        rosetta_attached = true;
                    }
                }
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
