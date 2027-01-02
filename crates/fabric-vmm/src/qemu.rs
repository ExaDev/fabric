//! `core.kvm` Level 0 for guests without a virtio driver for their disk, such as stock Windows media.
//!
//! QEMU boots the disk with UEFI firmware and shows it as an NVMe drive, for which such guests bring a driver. The firmware, its variables and the disk are the files of one snapshot in the [`CasLeaseStore`](fabric_traits::CasLeaseStore). QEMU runs in a jail of `bwrap` that has these files, `/dev/kvm` and the programs of the host, and no network.

use std::path::{Path, PathBuf};

use fabric_traits::{FabricError, FabricResult};
use serde_json::{Value, json};

pub use driver::{QemuDriver, VmEnd};

/// `payload_kind` of an artifact that brings its own firmware. Its `kernel_digest` is that of [`FIRMWARE_FILE`].
pub const FIRMWARE_PAYLOAD: &str = "uefi";
/// The files of such an artifact.
pub const FIRMWARE_FILE: &str = "firmware-code.fd";
pub const FIRMWARE_VARIABLES_FILE: &str = "firmware-vars.fd";
pub const DISK_FILE: &str = "disk.raw";

/// Where the jail has the files of the artifact, and the socket of the monitor.
const JAIL_FILES: &str = "/vm";
const JAIL_RUN: &str = "/run/vm";
const MONITOR_SOCKET: &str = "monitor.sock";

const PCI_CLASS_NVME: u64 = 0x0108;
/// Types of QEMU for what a PC had on its ISA bus.
const LEGACY_DEVICES: [&str; 5] = ["i8042", "isa-fdc", "isa-ide", "isa-parallel", "isa-serial"];

/// Builds the command that runs QEMU with KVM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuKvmLauncher {
    pub binary_path: PathBuf,
    pub arch: String,
}

impl QemuKvmLauncher {
    pub fn host_default() -> Self {
        let arch = std::env::consts::ARCH.to_string();
        let binary_path = PathBuf::from(format!("/usr/bin/qemu-system-{arch}"));
        Self { binary_path, arch }
    }

    /// The arguments of QEMU for a VM that boots the files in the directory `files` and listens for its monitor at `monitor`. The VM waits for the monitor to start it.
    pub fn build_args(&self, vcpus: u32, memory_bytes: u64, files: &Path, monitor: &Path) -> Vec<String> {
        let (machine, cpu) = match self.arch.as_str() {
            // Without what q35 has of its own beside the LPC bridge: a SATA controller, the SMBus, and the PS/2 and VMware ports. Windows takes a host that does not answer as Hyper-V does to be real hardware, and stops when a vCPU waits too long.
            // Of the interrupt controllers only the local APICs are in the kernel. With the PIC and the I/O APIC there too, a doorbell of the drive can wait for seconds on a nested KVM, until the firmware has given the drive up and finds nothing to boot.
            "x86_64" => (
                "q35,accel=kvm,kernel-irqchip=split,sata=off,smbus=off,i8042=off,vmport=off",
                "host,hv-relaxed=on,hv-vapic=on,hv-spinlocks=0x1fff,hv-time=on",
            ),
            _ => ("virt,accel=kvm,gic-version=host", "host"),
        };
        let node = |name: &str, file: &str, read_only: bool| {
            json!({
                "driver": "raw",
                "node-name": name,
                "read-only": read_only,
                "discard": "unmap",
                "file": { "driver": "file", "filename": files.join(file), "read-only": read_only, "discard": "unmap" },
            })
            .to_string()
        };
        let mut args = ["-no-user-config", "-nodefaults", "-S", "-display", "none"].map(String::from).to_vec();
        for (option, value) in [
            ("-machine", format!("{machine},pflash0=code,pflash1=variables")),
            ("-cpu", cpu.into()),
            ("-smp", vcpus.max(1).to_string()),
            ("-m", format!("{}M", memory_bytes / (1024 * 1024))),
            ("-blockdev", node("code", FIRMWARE_FILE, true)),
            ("-blockdev", node("variables", FIRMWARE_VARIABLES_FILE, false)),
            ("-blockdev", node("disk", DISK_FILE, false)),
            ("-device", "nvme,serial=fabric,drive=disk,bootindex=0".into()),
            ("-device", "bochs-display".into()),
            ("-device", "qemu-xhci".into()),
            ("-device", "usb-kbd".into()),
            ("-device", "usb-tablet".into()),
            ("-qmp", format!("unix:{},server=on,wait=off", monitor.display())),
            ("-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny".into()),
        ] {
            args.extend([option.into(), value]);
        }
        args
    }

    /// The arguments of `bwrap` that run QEMU in its jail. The files of the VM are in the directory `files` of the host, and its monitor listens in the directory `run`.
    pub fn build_jail_args(&self, vcpus: u32, memory_bytes: u64, files: &Path, run: &Path) -> Vec<String> {
        let text = |path: &Path| path.display().to_string();
        let inside = Path::new(JAIL_FILES);
        let (files, code) = (text(files), text(&files.join(FIRMWARE_FILE)));
        let jail_code = text(&inside.join(FIRMWARE_FILE));
        let mut args: Vec<String> = Vec::new();
        for option in [
            &["--unshare-all", "--unshare-user", "--uid", "65534", "--gid", "65534", "--cap-drop", "ALL"][..],
            &["--die-with-parent", "--new-session", "--clearenv"],
            &["--ro-bind", "/usr", "/usr"],
            // Links to directories below `/usr`, or such directories themselves.
            &["--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64"],
            &["--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache"],
            &["--proc", "/proc", "--dev", "/dev", "--dev-bind", "/dev/kvm", "/dev/kvm", "--tmpfs", "/tmp"],
            &["--bind", &files, JAIL_FILES, "--ro-bind", &code, &jail_code],
            &["--bind", &text(run), JAIL_RUN, "--chdir", JAIL_FILES, "--", &text(&self.binary_path)],
        ] {
            args.extend(option.iter().map(ToString::to_string));
        }
        args.extend(self.build_args(vcpus, memory_bytes, inside, &Path::new(JAIL_RUN).join(MONITOR_SOCKET)));
        args
    }
}

/// The PCI classes of the storage controllers in the answer to `query-pci`.
fn storage_controllers(buses: &Value) -> Vec<u64> {
    let list = |value: &Value, key: &str| value.get(key).and_then(Value::as_array).cloned().unwrap_or_default();
    let mut classes = Vec::new();
    let mut devices: Vec<Value> = buses.as_array().into_iter().flatten().flat_map(|bus| list(bus, "devices")).collect();
    while let Some(device) = devices.pop() {
        classes.extend(device.pointer("/class_info/class").and_then(Value::as_u64).filter(|class| class >> 8 == 1));
        devices.extend(device.get("pci_bridge").map(|bridge| list(bridge, "devices")).unwrap_or_default());
    }
    classes
}

/// The controllers of storage, input and ports in the answer to `qom-list` that are of the ISA bus or of IDE, by the names of their types. The timers, interrupt controllers and the speaker that belong to the chipset are not among them.
fn legacy_devices(children: &Value) -> Vec<String> {
    let types = children.as_array().into_iter().flatten().filter_map(|child| child.get("type")?.as_str());
    let devices = types.filter_map(|name| name.strip_prefix("child<")?.strip_suffix('>'));
    let legacy = devices.filter(|name| LEGACY_DEVICES.contains(name) || name.ends_with("-ide"));
    legacy.map(String::from).collect()
}

/// Refuse a machine that has other hardware than [`QemuKvmLauncher::build_args`] asks for, as a version of QEMU could that ignores an option.
fn check_hardware(pci: &Value, unattached: &Value) -> FabricResult<()> {
    let controllers = storage_controllers(pci);
    if controllers != [PCI_CLASS_NVME] {
        return Err(FabricError::InvalidState(format!("the VM has storage controllers of the PCI classes {controllers:#06x?}")));
    }
    let legacy = legacy_devices(unattached);
    if !legacy.is_empty() {
        return Err(FabricError::InvalidState(format!("the VM has the legacy devices {legacy:?}")));
    }
    Ok(())
}

mod driver {
    use std::collections::BTreeMap;
    use std::fmt;
    use std::fs::{self, File};
    use std::future::Future;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use fabric_schema::clock::BootTime;
    use fabric_schema::identity::{FabricId, HostId};
    use fabric_schema::lease::Digest32;
    use fabric_schema::runtime::{ArtifactRoot, CheckpointAbi, MediaType, StatePresenterKind, VcpuElasticityMode};
    use fabric_traits::CasLeaseStore;
    use fabric_traits::kvm_internal::VmmDriver;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::net::unix::OwnedWriteHalf;
    use tokio::process::{Child, Command};
    use tokio::sync::{Mutex, mpsc, oneshot, watch};
    use tokio::task::JoinHandle;
    use tokio::time::{sleep, timeout};

    use super::*;
    use crate::{CoreKvmRuntime, KvmLevel};

    /// QEMU opens its monitor before it does anything that takes long.
    const MONITOR_WAIT: Duration = Duration::from_secs(20);
    const POLL: Duration = Duration::from_millis(20);
    /// A guest closes its files after someone presses the power button.
    const SHUTDOWN_WAIT: Duration = Duration::from_secs(60);
    const QUIT_WAIT: Duration = Duration::from_secs(10);
    const LOG_TAIL_BYTES: usize = 2048;

    /// How a VM came to its end.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum VmEnd {
        /// The guest switched its machine off.
        GuestShutdown,
        /// The driver ended it.
        Stopped,
        /// QEMU ended by itself, and this is what it said.
        Failed(String),
    }

    fn failed(what: impl fmt::Display) -> impl FnOnce(std::io::Error) -> FabricError {
        move |e| FabricError::Transport(format!("{what}: {e}"))
    }

    /// The monitor of a QEMU process.
    struct Monitor {
        requests: OwnedWriteHalf,
        answers: mpsc::Receiver<Value>,
    }

    impl Monitor {
        /// Take over the monitor at the other end of `stream`. The task ends with the connection, and `guest_shutdown` is set by then if the guest switched its machine off.
        async fn open(stream: UnixStream, guest_shutdown: Arc<AtomicBool>) -> FabricResult<(Self, JoinHandle<()>)> {
            let (messages, requests) = stream.into_split();
            let (sender, answers) = mpsc::channel(1);
            let reader = tokio::spawn(async move {
                let mut lines = BufReader::new(messages).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let Ok(message) = serde_json::from_str::<Value>(&line) else { continue };
                    if message.get("event").and_then(Value::as_str) == Some("SHUTDOWN") {
                        let by_guest = message.pointer("/data/guest") == Some(&Value::Bool(true));
                        guest_shutdown.fetch_or(by_guest, Ordering::SeqCst);
                    } else if message.get("return").is_some() || message.get("error").is_some() {
                        // Whoever asked may have given up, and the events that follow still count.
                        let _ = sender.send(message).await;
                    }
                }
            });
            let mut monitor = Self { requests, answers };
            monitor.execute("qmp_capabilities", json!({})).await?;
            Ok((monitor, reader))
        }

        async fn execute(&mut self, command: &str, arguments: Value) -> FabricResult<Value> {
            let request = json!({ "execute": command, "arguments": arguments });
            self.requests.write_all(format!("{request}\n").as_bytes()).await.map_err(failed(command))?;
            let answer = timeout(MONITOR_WAIT, self.answers.recv()).await.ok().flatten();
            let answer = answer.ok_or_else(|| FabricError::Transport(format!("QEMU does not answer to {command}")))?;
            match answer.get("return") {
                Some(value) => Ok(value.clone()),
                None => Err(FabricError::Transport(format!("QEMU refuses {command}: {answer}"))),
            }
        }
    }

    /// A QEMU process and the task that waits for its end. Dropping this ends the process.
    struct Running {
        monitor: Monitor,
        stopping: Arc<AtomicBool>,
        /// Closed to kill the process.
        kill: Option<oneshot::Sender<()>>,
        end: watch::Receiver<Option<VmEnd>>,
    }

    impl Running {
        /// Have the guest shut down, or else end it.
        async fn stop(&mut self) -> VmEnd {
            if let Some(end) = self.end.borrow().clone() {
                return end;
            }
            self.stopping.store(true, Ordering::SeqCst);
            for (command, wait) in [("system_powerdown", SHUTDOWN_WAIT), ("quit", QUIT_WAIT)] {
                // It fails if the process ended meanwhile, which the wait then notices.
                let _ = self.monitor.execute(command, json!({})).await;
                if let Ok(end) = timeout(wait, ended(self.end.clone())).await {
                    return end;
                }
            }
            self.kill = None;
            ended(self.end.clone()).await
        }
    }

    async fn ended(mut end: watch::Receiver<Option<VmEnd>>) -> VmEnd {
        let ended = end.wait_for(Option::is_some).await.map(|end| end.clone());
        ended.ok().flatten().unwrap_or_else(|| VmEnd::Failed("nothing waits for QEMU any more".into()))
    }

    /// Wait for the end of `child` and say in `end` how it came.
    async fn supervise(
        mut child: Child,
        killed: oneshot::Receiver<()>,
        events: JoinHandle<()>,
        (guest_shutdown, stopping): (Arc<AtomicBool>, Arc<AtomicBool>),
        log: PathBuf,
        end: watch::Sender<Option<VmEnd>>,
    ) {
        let status = tokio::select! {
            status = child.wait() => status,
            _ = killed => {
                stopping.store(true, Ordering::SeqCst);
                let _ = child.start_kill();
                child.wait().await
            }
        };
        // The last events may still be on their way.
        let _ = events.await;
        end.send_replace(Some(if guest_shutdown.load(Ordering::SeqCst) {
            VmEnd::GuestShutdown
        } else if stopping.load(Ordering::SeqCst) {
            VmEnd::Stopped
        } else {
            VmEnd::Failed(format!("{status:?}: {}", log_tail(&log)))
        }));
    }

    fn log_tail(log: &Path) -> String {
        let log = fs::read(log).unwrap_or_default();
        String::from_utf8_lossy(&log[log.len().saturating_sub(LOG_TAIL_BYTES)..]).into_owned()
    }

    struct Slot {
        dir: PathBuf,
        vcpus: u32,
        memory_bytes: u64,
        running: Option<Running>,
    }

    impl Slot {
        fn files(&self) -> PathBuf {
            self.dir.join("files")
        }
    }

    /// Runs one QEMU process for each VM.
    pub struct QemuDriver {
        state_dir: PathBuf,
        launcher: QemuKvmLauncher,
        store: Arc<dyn CasLeaseStore>,
        slots: Mutex<BTreeMap<[u8; 16], Arc<Mutex<Slot>>>>,
    }

    impl fmt::Debug for QemuDriver {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("QemuDriver").field("state_dir", &self.state_dir).field("launcher", &self.launcher).finish_non_exhaustive()
        }
    }

    fn no_vm() -> FabricError {
        FabricError::NotFound("vm_id not found".into())
    }

    impl QemuDriver {
        /// A driver that keeps the files of its VMs below `state_dir` and takes them from `store`.
        pub fn new(state_dir: impl Into<PathBuf>, launcher: QemuKvmLauncher, store: Arc<dyn CasLeaseStore>) -> Self {
            Self { state_dir: state_dir.into(), launcher, store, slots: Mutex::default() }
        }

        async fn slot(&self, vm_id: [u8; 16]) -> FabricResult<Arc<Mutex<Slot>>> {
            self.slots.lock().await.get(&vm_id).cloned().ok_or_else(no_vm)
        }

        /// Press the power button of a VM, end it if the guest does not shut down for that, and say how it ended. Its disk stays until the VM is removed.
        ///
        /// # Errors
        ///
        /// If the driver has no such VM, or never started it.
        pub async fn stop(&self, vm_id: [u8; 16]) -> FabricResult<VmEnd> {
            let slot = self.slot(vm_id).await?;
            let mut slot = slot.lock().await;
            Ok(slot.running.as_mut().ok_or_else(no_vm)?.stop().await)
        }

        /// Wait for the end of a VM that was started.
        ///
        /// # Errors
        ///
        /// If the driver has no such VM.
        pub async fn wait(&self, vm_id: [u8; 16]) -> FabricResult<VmEnd> {
            let slot = self.slot(vm_id).await?;
            let end = slot.lock().await.running.as_ref().ok_or_else(no_vm)?.end.clone();
            Ok(ended(end).await)
        }

        /// Store the disk and the firmware variables of a VM that has ended, and return the root of the new snapshot. A VM that is removed before that leaves nothing.
        ///
        /// # Errors
        ///
        /// If the VM still runs, or the store fails.
        pub async fn commit(&self, vm_id: [u8; 16]) -> FabricResult<Digest32> {
            let slot = self.slot(vm_id).await?;
            let slot = slot.lock().await;
            if slot.running.as_ref().is_none_or(|running| running.end.borrow().is_none()) {
                return Err(FabricError::InvalidState("the disk of a VM is stored after it has run".into()));
            }
            self.store.ingest_tree(&slot.files()).await
        }

        /// Start the VM of the files that are in `slot`.
        async fn start(&self, slot: &Slot) -> FabricResult<Running> {
            let run = slot.dir.join("run");
            fs::create_dir_all(&run).map_err(failed(run.display()))?;
            let log = slot.dir.join("qemu.log");
            let output = File::create(&log).map_err(failed(log.display()))?;
            let errors = output.try_clone().map_err(failed(log.display()))?;
            let mut child = Command::new("bwrap")
                .args(self.launcher.build_jail_args(slot.vcpus, slot.memory_bytes, &slot.files(), &run))
                .stdin(Stdio::null())
                .stdout(output)
                .stderr(errors)
                .kill_on_drop(true)
                .spawn()
                .map_err(failed("start bwrap"))?;

            let guest_shutdown = Arc::new(AtomicBool::new(false));
            let connected = until_exit(&mut child, connect(&run.join(MONITOR_SOCKET))).await;
            let refused = || FabricError::Transport(format!("QEMU gives no monitor: {}", log_tail(&log)));
            let stream = connected.ok_or_else(refused)?;
            let (mut monitor, events) = Monitor::open(stream, Arc::clone(&guest_shutdown)).await?;
            let pci = monitor.execute("query-pci", json!({})).await?;
            let unattached = monitor.execute("qom-list", json!({ "path": "/machine/unattached" })).await?;
            check_hardware(&pci, &unattached)?;
            monitor.execute("cont", json!({})).await?;

            let stopping = Arc::new(AtomicBool::new(false));
            let (kill, killed) = oneshot::channel();
            let (sender, end) = watch::channel(None);
            tokio::spawn(supervise(child, killed, events, (guest_shutdown, Arc::clone(&stopping)), log, sender));
            Ok(Running { monitor, stopping, kill: Some(kill), end })
        }
    }

    /// Connect to a socket that a process is about to make.
    async fn connect(socket: &Path) -> UnixStream {
        loop {
            match UnixStream::connect(socket).await {
                Ok(stream) => return stream,
                Err(_) => sleep(POLL).await,
            }
        }
    }

    /// What `wanted` gives, unless `child` ends first or it takes too long.
    async fn until_exit<T>(child: &mut Child, wanted: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            wanted = timeout(MONITOR_WAIT, wanted) => wanted.ok(),
            _ = child.wait() => None,
        }
    }

    impl CoreKvmRuntime<QemuDriver> {
        /// The `core.kvm` of `driver`, which offers what a guest that knows nothing of it can have: neither another size nor a move while it runs.
        pub fn with_firmware(driver: QemuDriver, host_id: HostId, fabric_id: FabricId) -> Self {
            let mut runtime = Self::new(driver, host_id, fabric_id, KvmLevel::Level0Unikernel);
            runtime.caps.supported_media_types = vec![MediaType(MediaType::RAW_CAS_DIR.into())];
            runtime.caps.state_presenters = vec![StatePresenterKind::VmAttach];
            runtime.caps = runtime
                .caps
                .with_mobility_modes(&[])
                .with_checkpoint_abi(CheckpointAbi::None)
                .with_vcpu_elasticity_mode(VcpuElasticityMode::Fixed);
            runtime
        }
    }

    #[async_trait]
    impl VmmDriver for QemuDriver {
        async fn claim_warm_vm(&self, vcpus: u32, mem_bytes: u64) -> FabricResult<[u8; 16]> {
            let mut vm_id = [0; 16];
            vm_id[0] = 0xe0;
            vm_id[1..9].copy_from_slice(&BootTime::now().as_millis().to_le_bytes());
            vm_id[9..].copy_from_slice(&crate::next_slot_number());
            let dir = self.state_dir.join("qemu-vms").join(crate::hex(&vm_id));
            fs::create_dir_all(&dir).map_err(failed(dir.display()))?;
            let slot = Slot { dir, vcpus, memory_bytes: mem_bytes, running: None };
            self.slots.lock().await.insert(vm_id, Arc::new(Mutex::new(slot)));
            Ok(vm_id)
        }

        /// Boot the VM from `artifact`.
        async fn attach_vm_payload(&self, vm_id: [u8; 16], artifact: &ArtifactRoot) -> FabricResult<()> {
            let payload = artifact.boot_payload.as_ref().filter(|payload| payload.payload_kind == FIRMWARE_PAYLOAD);
            let payload = payload.filter(|_| artifact.media_type.0 == MediaType::RAW_CAS_DIR).ok_or_else(|| {
                FabricError::Unsupported(format!("QEMU boots a stored tree with a payload of the kind {FIRMWARE_PAYLOAD}"))
            })?;
            // Held while the VM starts, so that nothing removes its files.
            let slot = self.slot(vm_id).await?;
            let mut slot = slot.lock().await;
            if slot.running.is_some() {
                return Err(FabricError::InvalidState("the VM runs already".into()));
            }
            let files = slot.files();
            self.store.materialise_tree(Digest32(artifact.root_hash), &files).await?;
            let firmware = fs::read(files.join(FIRMWARE_FILE)).map_err(failed(FIRMWARE_FILE))?;
            if *blake3::hash(&firmware).as_bytes() != payload.kernel_digest {
                return Err(FabricError::Denied("the firmware is not the one that the artifact names".into()));
            }
            for file in [FIRMWARE_VARIABLES_FILE, DISK_FILE] {
                fs::metadata(files.join(file)).map_err(failed(file))?;
            }
            slot.running = Some(self.start(&slot).await?);
            Ok(())
        }

        async fn attach_dax_pack(&self, _vm_id: [u8; 16], _pack_root: Digest32) -> FabricResult<()> {
            Err(unsupported("DAX"))
        }

        async fn map_private_cow(&self, _vm_id: [u8; 16], _cow_root: Digest32) -> FabricResult<()> {
            Err(unsupported("a shared base of memory"))
        }

        async fn resize_virtio_mem(&self, _vm_id: [u8; 16], _plugged_bytes: u64) -> FabricResult<()> {
            Err(unsupported("another size of memory"))
        }

        async fn set_vcpu_acpi_psci(&self, _vm_id: [u8; 16], _enabled_vcpus: u32) -> FabricResult<()> {
            Err(unsupported("another number of vCPUs"))
        }

        async fn attach_display(&self, _vm_id: [u8; 16], _waypipe_socket: &str) -> FabricResult<()> {
            Err(unsupported("a Wayland display"))
        }

        async fn rotate_non_cvm_clock_vsock(&self, _vm_id: [u8; 16], _boot_time: BootTime) -> FabricResult<()> {
            Err(unsupported("vsock"))
        }

        async fn multifd_precopy(&self, _vm_id: [u8; 16], _dst_host: HostId) -> FabricResult<()> {
            Err(unsupported("live migration"))
        }

        async fn quiesce(&self, vm_id: [u8; 16]) -> FabricResult<()> {
            let slot = self.slots.lock().await.remove(&vm_id).ok_or_else(no_vm)?;
            let mut slot = slot.lock().await;
            if let Some(running) = &mut slot.running {
                running.stop().await;
            }
            fs::remove_dir_all(&slot.dir).map_err(failed(slot.dir.display()))
        }
    }

    fn unsupported(what: &str) -> FabricError {
        FabricError::Unsupported(format!("a guest without virtio drivers has no use for {what}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        type Opened = FabricResult<(Monitor, JoinHandle<()>)>;

        /// Open a monitor that sends the next of `answers` for each request and then closes. Also returns whether the guest switched its machine off, and the requests.
        async fn open_monitor(answers: Vec<String>) -> (Opened, Arc<AtomicBool>, JoinHandle<Vec<String>>) {
            let (own, other) = UnixStream::pair().unwrap();
            let requests = tokio::spawn(async move {
                let (requests, mut messages) = other.into_split();
                messages.write_all(b"{\"QMP\": {\"version\": {}, \"capabilities\": []}}\r\n").await.unwrap();
                let (mut requests, mut commands) = (BufReader::new(requests).lines(), Vec::new());
                for answer in answers {
                    let request: Value = serde_json::from_str(&requests.next_line().await.unwrap().unwrap()).unwrap();
                    commands.push(request["execute"].as_str().unwrap().to_owned());
                    messages.write_all(answer.as_bytes()).await.unwrap();
                }
                commands
            });
            let guest_shutdown = Arc::new(AtomicBool::new(false));
            (Monitor::open(own, Arc::clone(&guest_shutdown)).await, guest_shutdown, requests)
        }

        #[tokio::test]
        async fn the_monitor_tells_answers_from_refusals_and_events() {
            let answers = [
                "{\"return\": {}}\r\n",
                "{\"event\": \"RESUME\"}\r\n{\"return\": [1]}\r\n",
                "{\"error\": {\"class\": \"GenericError\", \"desc\": \"no\"}}\r\n",
            ];
            let (opened, guest_shutdown, requests) = open_monitor(answers.map(String::from).to_vec()).await;
            let (mut monitor, events) = opened.unwrap();
            assert_eq!(monitor.execute("query-pci", json!({})).await.unwrap(), json!([1]));
            let refused = monitor.execute("cont", json!({})).await.unwrap_err().to_string();
            assert!(refused.contains("cont") && refused.contains("GenericError"), "{refused}");
            assert_eq!(requests.await.unwrap(), ["qmp_capabilities", "query-pci", "cont"]);
            events.await.unwrap();
            assert!(monitor.execute("quit", json!({})).await.is_err(), "the connection is closed");
            assert!(!guest_shutdown.load(Ordering::SeqCst));
        }

        #[tokio::test]
        async fn only_a_shutdown_by_the_guest_counts_as_one() {
            for by_guest in [false, true] {
                // Two messages in one write, as QEMU may send them.
                let shutdown = json!({ "event": "SHUTDOWN", "data": { "guest": by_guest, "reason": "x" } });
                let (opened, guest_shutdown, _) = open_monitor(vec![format!("{{\"return\": {{}}}}\r\n{shutdown}\r\n")]).await;
                opened.unwrap().1.await.unwrap();
                assert_eq!(guest_shutdown.load(Ordering::SeqCst), by_guest);
            }
        }

        /// The end that is told of a process that runs `script`, with the driver stopping it or not.
        async fn end_of(script: &str, stop: bool) -> VmEnd {
            let dir = tempfile::tempdir().unwrap();
            let log = dir.path().join("qemu.log");
            let output = File::create(&log).unwrap();
            let child = Command::new("sh").args(["-c", script]).stdout(output).spawn().unwrap();
            let (kill, killed) = oneshot::channel();
            let (sender, end) = watch::channel(None);
            let flags = (Arc::default(), Arc::default());
            let supervised = tokio::spawn(supervise(child, killed, tokio::spawn(async {}), flags, log, sender));
            let kept = if stop { drop(kill); None } else { Some(kill) };
            let end = ended(end).await;
            supervised.await.unwrap();
            drop(kept);
            end
        }

        #[tokio::test]
        async fn the_end_of_the_process_is_told_with_its_last_words() {
            let VmEnd::Failed(words) = end_of("echo no such firmware; exit 3", false).await else { panic!("it failed") };
            assert!(words.contains("no such firmware"), "{words}");
            assert_eq!(end_of("exec sleep 600", true).await, VmEnd::Stopped);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args_after<'a>(args: &'a [String], option: &str) -> Vec<&'a str> {
        args.windows(2).filter(|pair| pair[0] == option).map(|pair| pair[1].as_str()).collect()
    }

    #[test]
    fn a_disk_is_booted_by_firmware_from_one_nvme_drive() {
        for (arch, machine) in [("x86_64", "q35"), ("aarch64", "virt")] {
            let launcher = QemuKvmLauncher { binary_path: PathBuf::from("/usr/bin/qemu"), arch: arch.into() };
            let args = launcher.build_args(2, 512 << 20, Path::new("/files"), Path::new("/run/monitor"));
            let [chosen] = args_after(&args, "-machine")[..] else { panic!("{args:?}") };
            assert!(chosen.starts_with(&format!("{machine},accel=kvm,")) && chosen.ends_with("pflash0=code,pflash1=variables"));
            assert!(args.contains(&"-nodefaults".into()) && !args.contains(&"-kernel".into()));
            assert_eq!((args_after(&args, "-smp"), args_after(&args, "-m")), (vec!["2"], vec!["512M"]));
            let devices = args_after(&args, "-device");
            assert_eq!(devices.iter().filter(|device| device.contains("drive=")).count(), 1);
            let nodes: Vec<Value> = args_after(&args, "-blockdev").iter().map(|node| serde_json::from_str(node).unwrap()).collect();
            let shown: Vec<_> = nodes.iter().map(|node| (node["file"]["filename"].as_str().unwrap(), node["read-only"] == true)).collect();
            assert_eq!(shown, [("/files/firmware-code.fd", true), ("/files/firmware-vars.fd", false), ("/files/disk.raw", false)]);
        }
    }

    #[test]
    fn the_jail_has_the_files_of_the_vm_and_no_others_that_it_can_write() {
        let args = QemuKvmLauncher::host_default().build_jail_args(1, 1 << 30, Path::new("/state/files"), Path::new("/state/run"));
        let end = args.iter().position(|arg| arg == "--").unwrap();
        let (jail, qemu) = args.split_at(end);
        assert!(jail.contains(&"--unshare-all".into()) && jail.contains(&"--die-with-parent".into()));
        assert!(!jail.contains(&"--share-net".into()));
        assert_eq!(args_after(jail, "--bind"), ["/state/files", "/state/run"]);
        assert_eq!(args_after(jail, "--dev-bind"), ["/dev/kvm"]);
        assert!(args_after(jail, "--ro-bind").contains(&"/state/files/firmware-code.fd"));
        assert!(!qemu.iter().any(|arg| arg.contains("/state/")), "QEMU knows only paths in its jail");
    }

    #[test]
    fn a_machine_with_other_hardware_is_refused() {
        let device = |class: u64| json!({ "class_info": { "class": class } });
        let behind_bridge = |class| json!({ "class_info": { "class": 0x0604 }, "pci_bridge": { "devices": [device(class)] } });
        let types = |names: &[&str]| names.iter().map(|name| json!({ "type": format!("child<{name}>") })).collect::<Vec<_>>();
        let chipset = json!(types(&["ICH9-LPC", "mc146818rtc", "kvm-i8259", "isa-pcspk", "host-x86_64-cpu"]));
        let pci = |devices: Vec<Value>| json!([{ "bus": 0, "devices": devices }]);

        check_hardware(&pci(vec![device(0x0600), device(0x0108)]), &chipset).unwrap();
        check_hardware(&pci(vec![device(0x0600), behind_bridge(0x0108)]), &chipset).unwrap();
        for controllers in [vec![], vec![device(0x0101)], vec![device(0x0108), device(0x0106)], vec![device(0x0108), behind_bridge(0x0108)]] {
            assert!(check_hardware(&pci(controllers.clone()), &chipset).is_err(), "{controllers:?}");
        }
        for legacy in ["i8042", "isa-fdc", "isa-serial", "piix3-ide"] {
            let refused = check_hardware(&pci(vec![device(0x0108)]), &json!(types(&["ICH9-LPC", legacy]))).unwrap_err();
            assert!(refused.to_string().contains(legacy), "{refused}");
        }
    }
}
