//! A PCI device of this host in sessions of `core.kvm`, with the hypervisor and the guests running.
//!
//! It needs root on an x86_64 Linux host with `/dev/kvm`, `cloud-hypervisor` and an IOMMU, and the paths of these in the environment: `FABRIC_TEST_CLOUD_HYPERVISOR`, `FABRIC_TEST_KERNEL` with a driver for NVMe and hotplug by ACPI, and `FABRIC_TEST_BUSYBOX`. `FABRIC_TEST_VFIO_DEVICE` is the PCI address of an NVMe disk that is bound to `vfio-pci`. The test writes over the start of that disk.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use conformance_tests::microvm_logs::MicrovmLogsOnPanic;
use conformance_tests::step::{STEP_LIMIT, ends_within};
use fabric_schema::identity::{EntityId, FabricId, HostId};
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, LivenessAndIdleSource, MediaType, RuntimeId, StatePresenterKind,
};
use fabric_traits::{ExecutionRuntime, FabricError, FabricResult, NodeBoundHandler, RuntimeClaimSpec, RuntimeHandle};
use fabric_vmm::cloud_hypervisor::{CloudHypervisorDriver, LiveKvmVmSpec};
use fabric_vmm::initramfs::CpioBuilder;
use fabric_vmm::node_bound::{KvmNodeBoundHandler, SessionMover};
use fabric_vmm::{CoreKvmRuntime, KvmLevel};
use tokio::sync::mpsc;

const HERE: HostId = HostId([1; 32]);
const THERE: HostId = HostId([2; 32]);
const PAUSE: Duration = Duration::from_millis(200);
const MEMORY: u64 = 256 << 20;
/// Each time that the guest gets a disk, it prints the first word on it and writes its own name there.
const INIT: &str = "#!/bin/busybox sh
export PATH=/bin
busybox mkdir -p /dev /proc /sys
busybox mount -t proc proc /proc
busybox mount -t sysfs sys /sys
busybox mount -t devtmpfs dev /dev
# It links to the path of its own program, which it reads from /proc.
busybox --install -s /bin
echo guest $guest is up
while :; do
  # The disk has its name before it can be opened.
  until true 2> /dev/null < /dev/nvme0n1; do usleep 100000; done
  read word rest < /dev/nvme0n1
  echo guest $guest found $word
  echo $guest was here > /run-word
  dd if=/run-word of=/dev/nvme0n1 bs=4096 conv=sync,fsync 2> /dev/null && echo guest $guest wrote
  while [ -b /dev/nvme0n1 ]; do usleep 100000; done
  echo guest $guest let go
done
";

fn path_from(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

/// Nothing here moves, because a session that may not move does not come to its mover.
struct NoMover;

#[async_trait]
impl SessionMover for NoMover {
    async fn move_session(&self, _: [u8; 16], _: HostId) -> FabricResult<()> {
        panic!("the session with a device was moved")
    }

    async fn suspend_standby(&self, _: [u8; 16]) -> FabricResult<()> {
        Ok(())
    }

    async fn resume_standby(&self, _: [u8; 16]) {}
}

struct Host {
    runtime: Arc<CoreKvmRuntime<CloudHypervisorDriver>>,
    dir: tempfile::TempDir,
}

struct Session {
    id: [u8; 16],
    vm: [u8; 16],
    name: &'static str,
    handle: RuntimeHandle,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let driver = CloudHypervisorDriver::open(dir.path(), path_from("FABRIC_TEST_CLOUD_HYPERVISOR")).unwrap();
        let mut archive = CpioBuilder::new();
        archive.add_dir("bin", 0o755);
        archive.add_file("bin/busybox", 0o755, fs::read(path_from("FABRIC_TEST_BUSYBOX")).unwrap());
        archive.add_file("init", 0o755, INIT.into());
        fs::write(dir.path().join("initrd"), archive.finish().unwrap()).unwrap();
        Self { runtime: Arc::new(CoreKvmRuntime::new(driver, HERE, FabricId([2; 5]), KvmLevel::Level2FullGuest)), dir }
    }

    async fn boot(&self, name: &'static str, number: u8) -> Session {
        let id = [number; 16];
        let claim = RuntimeClaimSpec {
            session_id: id,
            entity_id: EntityId([number; 32]),
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: ArtifactRoot {
                root_hash: [4; 32],
                media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
                size_bytes: 1,
                manifest_cbor: vec![0xa0],
                boot_payload: None,
                extra: BTreeMap::new(),
            },
            presenter_kind: StatePresenterKind::VmAttach,
            liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            vcpus: 1,
            memory_bytes: MEMORY,
            extra: BTreeMap::new(),
        };
        let handle = self.runtime.claim(claim).await.unwrap();
        let vm = self.runtime.vm_id(&handle).await.unwrap();
        let spec = LiveKvmVmSpec {
            kernel_path: path_from("FABRIC_TEST_KERNEL"),
            initrd_path: Some(self.dir.path().join("initrd")),
            cmdline: format!("console=ttyS0 panic=-1 rdinit=/init guest={name}"),
            vcpus: 1,
            memory_bytes: MEMORY,
            seccomp: true,
            enable_vsock: false,
            disks: Vec::new(),
            pmem_files: Vec::new(),
            virtiofs_sockets: Vec::new(),
            net_taps: Vec::new(),
        };
        self.runtime.driver().boot_live_vm(vm, &spec).await.unwrap();
        let session = Session { id, vm, name, handle };
        self.says(&session, "is up").await;
        session
    }

    /// Wait until the guest of `session` has printed `what`.
    async fn says(&self, session: &Session, what: &str) {
        let line = format!("guest {} {what}", session.name);
        let printed = async {
            loop {
                let log = self.runtime.driver().read_serial_log(session.vm).await.unwrap_or_default();
                if log.lines().any(|printed| printed.trim_end() == line) {
                    return;
                }
                tokio::time::sleep(PAUSE).await;
            }
        };
        if tokio::time::timeout(STEP_LIMIT, printed).await.is_err() {
            panic!("the guest does not print '{line}'");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs with a device of this host: see the head of this file"]
async fn a_device_goes_from_one_session_to_the_next_and_keeps_its_session_here() {
    let device = std::env::var("FABRIC_TEST_VFIO_DEVICE").expect("FABRIC_TEST_VFIO_DEVICE is not set");
    let driver = fs::canonicalize(Path::new("/sys/bus/pci/devices").join(&device).join("driver")).unwrap();
    assert!(driver.ends_with("vfio-pci"), "{device} is bound to {}", driver.display());

    let host = Host::new();
    let _logs = MicrovmLogsOnPanic::new(host.dir.path());
    let (yields, _) = mpsc::unbounded_channel();
    let handler = KvmNodeBoundHandler::new(Arc::clone(&host.runtime), Arc::new(NoMover), yields, STEP_LIMIT);
    let plug = async |session: &Session, attach: bool| {
        let plugged = ends_within(STEP_LIMIT, &(session.name, attach), handler.vfio_hotplug(session.id, &device, attach)).await;
        if let Err(e) = plugged {
            let answer = tokio::time::timeout(STEP_LIMIT, async {
                host.runtime.driver().api_client(session.vm).await?.vm_info().await
            }).await;
            panic!("guest {}, attach={attach}: {e}; vm.info asked again: {answer:?}", session.name);
        }
    };
    let first = host.boot("first", 1).await;
    let second = host.boot("second", 2).await;

    plug(&first, true).await;
    host.says(&first, "wrote").await;
    assert!(handler.block_dormant_if_held(first.id).await.unwrap(), "a session with a device may go dormant");
    let moved = handler.evacuate_to_host(first.id, THERE).await;
    assert!(matches!(&moved, Err(FabricError::HeldNodeBound(why)) if why.contains(&device)), "{moved:?}");

    let pid = host.runtime.driver().child_pid(first.vm).await.unwrap().unwrap();
    let killed = std::process::Command::new("/bin/busybox")
        .args(["kill", "-KILL", &pid.to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let stat = PathBuf::from(format!("/proc/{pid}/stat"));
    ends_within(STEP_LIMIT, &"the killed VMM exits", async {
        loop {
            match fs::read_to_string(&stat) {
                Ok(line) if line.rsplit_once(") ").is_some_and(|(_, fields)| fields.starts_with("Z ")) => break,
                Ok(_) => tokio::time::sleep(PAUSE).await,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => panic!("could not read the VMM process state: {e}"),
            }
        }
    }).await;
    eprintln!("Proof: deliberately killed the first Cloud Hypervisor process");
    plug(&first, false).await;
    host.says(&first, "let go").await;
    assert!(!handler.block_dormant_if_held(first.id).await.unwrap());

    plug(&second, true).await;
    // What the first guest wrote, so both had the device itself.
    host.says(&second, "found first").await;
    plug(&second, false).await;
    host.says(&second, "let go").await;
    for session in [first, second] {
        host.runtime.quiesce(&session.handle).await.unwrap();
    }
}
