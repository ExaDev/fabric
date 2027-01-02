//! `core.kvm` Level 0 with QEMU: a disk image that boots by its own firmware, from the store and back into it.
//!
//! The tests that boot need root on an x86_64 Linux host with `/dev/kvm`, `qemu-system-x86_64`, `bwrap` and OVMF. The one for stock Windows takes a raw image of an installed system from `FABRIC_LIVE_WINDOWS_DISK`. The others make their own image with GRUB, `sfdisk` and mtools.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use cascade_leasefs::LocalCasLeaseStore;
use fabric_schema::clock::LeaseTimingPolicy;
use fabric_schema::identity::{EntityId, FabricId, HostId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, BootPayloadSpec, LivenessAndIdleSource, MediaType, RuntimeId,
    StatePresenterKind, VcpuElasticityMode,
};
use fabric_traits::{CasLeaseStore, ExecutionRuntime, FabricError, FabricResult, RuntimeClaimSpec, RuntimeHandle};
use fabric_vmm::CoreKvmRuntime;
use fabric_vmm::qemu::{
    DISK_FILE, FIRMWARE_FILE, FIRMWARE_PAYLOAD, FIRMWARE_VARIABLES_FILE, QemuDriver, QemuKvmLauncher, VmEnd,
};
use tempfile::TempDir;
use tokio::time::timeout;

const SECTOR: u64 = 512;
const DISK_SECTORS: u64 = 64 * 2048;
/// The EFI system partition, which leaves room for both partition tables.
const PARTITION_START: u64 = 2048;
const PARTITION_SECTORS: u64 = DISK_SECTORS - 2 * PARTITION_START;
/// The length that GRUB gives its environment block.
const ENVIRONMENT_BYTES: usize = 1024;
const BOOT_WAIT: Duration = Duration::from_secs(120);

struct Host {
    dir: TempDir,
    store: Arc<LocalCasLeaseStore>,
    runtime: CoreKvmRuntime<QemuDriver>,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalCasLeaseStore::open(dir.path().join("store"), LeaseTimingPolicy::default()).unwrap());
        let driver = QemuDriver::new(dir.path().join("state"), QemuKvmLauncher::host_default(), store.clone());
        let runtime = CoreKvmRuntime::with_firmware(driver, HostId([1; 32]), FabricId([2; 5]));
        Self { dir, store, runtime }
    }

    async fn store_files(&self, files: &[(&str, &[u8])]) -> Digest32 {
        let source = self.dir.path().join("image");
        fs::create_dir_all(&source).unwrap();
        for (name, content) in files {
            fs::write(source.join(name), content).unwrap();
        }
        self.store.ingest_tree(&source).await.unwrap()
    }

    /// Store an image with the firmware of the host and the disk `disk`.
    async fn store_image(&self, disk: &Path) -> (Digest32, Digest32) {
        let firmware = fs::read("/usr/share/OVMF/OVMF_CODE_4M.fd").unwrap();
        let variables = fs::read("/usr/share/OVMF/OVMF_VARS_4M.fd").unwrap();
        fs::create_dir_all(self.dir.path().join("image")).unwrap();
        run(Command::new("cp").arg("--sparse=always").arg(disk).arg(self.dir.path().join("image").join(DISK_FILE)));
        let root = self.store_files(&[(FIRMWARE_FILE, &firmware), (FIRMWARE_VARIABLES_FILE, &variables)]).await;
        (root, Digest32(*blake3::hash(&firmware).as_bytes()))
    }

    async fn claim(&self, root: Digest32, kind: &str, firmware: Digest32, memory_bytes: u64) -> FabricResult<RuntimeHandle> {
        let spec = RuntimeClaimSpec {
            session_id: [3; 16],
            entity_id: EntityId([4; 32]),
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: ArtifactRoot {
                root_hash: root.0,
                media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
                size_bytes: DISK_SECTORS * SECTOR,
                manifest_cbor: vec![0xa0],
                boot_payload: Some(BootPayloadSpec {
                    payload_kind: kind.into(),
                    kernel_digest: firmware.0,
                    initrd_digest: None,
                    cmdline: Vec::new(),
                    extra: BTreeMap::new(),
                }),
                extra: BTreeMap::new(),
            },
            presenter_kind: StatePresenterKind::VmAttach,
            liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            vcpus: 2,
            memory_bytes,
            extra: BTreeMap::new(),
        };
        self.runtime.claim(spec).await
    }

    /// Boot the test payload that does `commands`, and return the root of its image too.
    async fn boot(&self, commands: &str) -> (RuntimeHandle, [u8; 16], Digest32) {
        let (root, firmware) = self.store_image(&bootable_disk(self.dir.path(), commands)).await;
        let handle = self.claim(root, FIRMWARE_PAYLOAD, firmware, 512 << 20).await.unwrap();
        let vm_id = self.runtime.vm_id(&handle).await.unwrap();
        (handle, vm_id, root)
    }

    /// What the payload left in its environment block, on the disk of the snapshot `root`.
    async fn environment(&self, root: Digest32) -> String {
        let files = self.dir.path().join("read-back");
        self.store.materialise_tree(root, &files).await.unwrap();
        let disk = files.join(DISK_FILE);
        output(Command::new("mtype").arg("-i").arg(partition(&disk)).arg("::/booted.env"))
    }

    /// The directories that the driver keeps for its VMs.
    fn kept(&self) -> usize {
        fs::read_dir(self.dir.path().join("state/qemu-vms")).unwrap().count()
    }
}

fn output(command: &mut Command) -> String {
    let output = command.stderr(Stdio::inherit()).output().unwrap();
    assert!(output.status.success(), "{command:?}: {}", output.status);
    String::from_utf8(output.stdout).unwrap()
}

fn run(command: &mut Command) {
    output(command);
}

/// The first partition of `disk`, as mtools name it.
fn partition(disk: &Path) -> String {
    format!("{}@@{}", disk.display(), PARTITION_START * SECTOR)
}

/// A disk whose EFI system partition has GRUB as its boot loader. GRUB marks the disk and then does `commands`.
fn bootable_disk(dir: &Path, commands: &str) -> PathBuf {
    let (disk, script, loader) = (dir.join("made.raw"), dir.join("grub.cfg"), dir.join("BOOTX64.EFI"));
    let mark = "search --no-floppy --file --set=esp /booted.env\nset booted=yes\nsave_env --file ($esp)/booted.env booted\n";
    fs::write(&script, format!("{mark}{commands}\n")).unwrap();
    run(Command::new("grub-mkstandalone")
        .args(["--format=x86_64-efi", "--modules=part_gpt fat search search_fs_file loadenv halt sleep", "--output"])
        .arg(&loader)
        .arg(format!("boot/grub/grub.cfg={}", script.display())));

    fs::File::create(&disk).unwrap().set_len(DISK_SECTORS * SECTOR).unwrap();
    let mut sfdisk = Command::new("sfdisk").arg("--quiet").arg(&disk).stdin(Stdio::piped()).spawn().unwrap();
    let table = format!("label: gpt\nstart={PARTITION_START}, size={PARTITION_SECTORS}, type=uefi\n");
    sfdisk.stdin.take().unwrap().write_all(table.as_bytes()).unwrap();
    assert!(sfdisk.wait().unwrap().success());

    let block = dir.join("booted.env");
    fs::write(&block, format!("{:#<ENVIRONMENT_BYTES$}", "# GRUB Environment Block\n")).unwrap();
    let partition = partition(&disk);
    run(Command::new("mformat").args(["-i", &partition, "-T", &PARTITION_SECTORS.to_string(), "::"]));
    run(Command::new("mmd").args(["-i", &partition, "::/EFI", "::/EFI/BOOT"]));
    run(Command::new("mcopy").args(["-i", &partition]).arg(&loader).arg("::/EFI/BOOT/BOOTX64.EFI"));
    run(Command::new("mcopy").args(["-i", &partition]).arg(&block).arg("::/booted.env"));
    disk
}

/// The processes of this host whose program is QEMU.
fn qemu_processes() -> Vec<PathBuf> {
    let processes = fs::read_dir("/proc").unwrap().map(|entry| entry.unwrap().path());
    processes.filter(|process| fs::read_link(process.join("exe")).is_ok_and(|exe| exe.ends_with("qemu-system-x86_64"))).collect()
}

#[tokio::test]
async fn an_artifact_that_does_not_say_what_it_boots_is_refused() {
    let host = Host::new();
    let firmware = Digest32(*blake3::hash(b"firmware").as_bytes());
    let root = host.store_files(&[(FIRMWARE_FILE, b"firmware"), (FIRMWARE_VARIABLES_FILE, b"variables")]).await;
    let refused = |claimed: FabricResult<RuntimeHandle>| claimed.expect_err("it was claimed");

    assert!(matches!(refused(host.claim(root, "linux", firmware, 1 << 30).await), FabricError::Unsupported(_)));
    let other = Digest32(*blake3::hash(b"other firmware").as_bytes());
    assert!(matches!(refused(host.claim(root, FIRMWARE_PAYLOAD, other, 1 << 30).await), FabricError::Denied(_)));
    let without_disk = refused(host.claim(root, FIRMWARE_PAYLOAD, firmware, 1 << 30).await);
    assert!(without_disk.to_string().contains(DISK_FILE), "{without_disk}");
    let unknown = refused(host.claim(Digest32([9; 32]), FIRMWARE_PAYLOAD, firmware, 1 << 30).await);
    assert!(matches!(unknown, FabricError::NotFound(_)), "{unknown}");
    assert_eq!(host.kept(), 0, "a refused VM leaves its files");
}

#[test]
fn the_runtime_offers_only_what_the_guest_can_have() {
    let host = Host::new();
    let offered = host.runtime.capabilities();
    assert_eq!(offered.vcpu_elasticity_mode().unwrap(), Some(VcpuElasticityMode::Fixed));
    assert_eq!(offered.mobility_modes(), []);
    assert_eq!(offered.supported_media_types, [MediaType(MediaType::RAW_CAS_DIR.into())]);
}

#[tokio::test]
#[ignore = "needs /dev/kvm, QEMU, OVMF and root"]
async fn a_disk_of_the_store_boots_by_its_firmware_and_goes_back_with_what_the_guest_wrote() {
    let host = Host::new();
    let (handle, vm_id, root) = host.boot("halt").await;
    let driver = host.runtime.driver();
    assert_eq!(timeout(BOOT_WAIT, driver.wait(vm_id)).await.expect("the guest does not halt").unwrap(), VmEnd::GuestShutdown);

    let next = driver.commit(vm_id).await.unwrap();
    assert!(host.environment(next).await.contains("booted=yes"));
    assert!(!host.environment(root).await.contains("booted=yes"), "the first snapshot changed");
    host.runtime.quiesce(&handle).await.unwrap();
    assert_eq!(host.kept(), 0);
}

#[tokio::test]
#[ignore = "needs /dev/kvm, QEMU, OVMF and root"]
async fn qemu_runs_in_a_jail_and_ends_with_its_vm() {
    let host = Host::new();
    let (handle, vm_id, _) = host.boot("sleep 3600").await;
    let driver = host.runtime.driver();
    let [qemu] = &qemu_processes()[..] else { panic!("one VM has one process") };

    let state = fs::read_to_string(qemu.join("status")).unwrap();
    let field = |name: &str| state.lines().find_map(|line| line.strip_prefix(name)).unwrap().trim();
    assert_eq!((field("CapEff:"), field("Seccomp:"), field("NoNewPrivs:")), ("0000000000000000", "2", "1"));
    for namespace in ["net", "pid", "mnt", "ipc", "user"] {
        let of = |process: &Path| fs::read_link(process.join("ns").join(namespace)).unwrap();
        assert_ne!(of(qemu), of(Path::new("/proc/self")), "{namespace}");
    }
    let mut seen: Vec<_> = fs::read_dir(qemu.join("root")).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    seen.retain(|name| !["dev", "lib", "lib64", "proc", "tmp", "usr"].iter().any(|known| name == known));
    seen.sort();
    assert_eq!(seen, ["etc", "run", "vm"]);
    assert!(!qemu.join("root/etc/passwd").exists());

    assert!(matches!(driver.commit(vm_id).await, Err(FabricError::InvalidState(_))), "the disk is in use");
    assert!(matches!(host.runtime.resize(&handle, 4, 1 << 30).await, Err(FabricError::Unsupported(_))));
    // GRUB does not listen to the power button.
    assert_eq!(driver.stop(vm_id).await.unwrap(), VmEnd::Stopped);
    assert_eq!(qemu_processes(), Vec::<PathBuf>::new());
    host.runtime.quiesce(&handle).await.unwrap();
}

#[tokio::test]
#[ignore = "needs /dev/kvm, QEMU, OVMF and root"]
async fn the_death_of_qemu_is_told_as_a_failure() {
    let host = Host::new();
    let (handle, vm_id, _) = host.boot("sleep 3600").await;
    let [qemu] = &qemu_processes()[..] else { panic!("one VM has one process") };
    run(Command::new("kill").arg("-KILL").arg(qemu.file_name().unwrap()));
    let end = timeout(BOOT_WAIT, host.runtime.driver().wait(vm_id)).await.expect("nothing notices the death").unwrap();
    assert!(matches!(end, VmEnd::Failed(_)), "{end:?}");
    host.runtime.quiesce(&handle).await.unwrap();
    assert_eq!(host.kept(), 0);
}

/// Only a system that is up and has the drivers of its disk and of ACPI shuts down for the power button: the firmware and the boot loader do not listen to it.
#[tokio::test]
#[ignore = "needs a raw image of an installed Windows in FABRIC_LIVE_WINDOWS_DISK, /dev/kvm, QEMU, OVMF and root"]
async fn stock_windows_boots_from_the_store_and_shuts_down() {
    let disk = PathBuf::from(std::env::var_os("FABRIC_LIVE_WINDOWS_DISK").expect("FABRIC_LIVE_WINDOWS_DISK is not set"));
    let host = Host::new();
    let (root, firmware) = host.store_image(&disk).await;
    let handle = host.claim(root, FIRMWARE_PAYLOAD, firmware, 4 << 30).await.unwrap();
    let vm_id = host.runtime.vm_id(&handle).await.unwrap();
    let driver = host.runtime.driver();
    let early = timeout(5 * BOOT_WAIT, driver.wait(vm_id)).await;
    assert!(early.is_err(), "Windows ended by itself: {early:?}");
    assert_eq!(driver.stop(vm_id).await.unwrap(), VmEnd::GuestShutdown);
    assert_ne!(driver.commit(vm_id).await.unwrap(), root);
    host.runtime.quiesce(&handle).await.unwrap();
}
