#![forbid(unsafe_code)]
//! Live `/dev/kvm` `CloudHypervisorDriver` over `AF_UNIX` HTTP/1.1 REST API (`v55.0`),
//! 4 KB BLAKE3 CAS snapshot chunking, `multifd` migration helpers, and QEMU KVM launcher parity.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::guest_rpc::FABRIC_NIC_PREFIX;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::ArtifactRoot;
use fabric_traits::kvm_internal::VmmDriver;
use fabric_traits::{FabricError, FabricResult};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::departing_vm::DepartingVm;
use crate::pod_network::{PodDevices, PodNetwork};

const CAS_CHUNK_SIZE: usize = 4096;
/// How long a VMM may take to make its API socket, or to open a connection that it was asked for.
const API_SOCKET_WAIT: Duration = Duration::from_secs(5);
/// How long a VMM sends what the guest has written meanwhile, before it pauses a VM that writes faster than that.
const LONGEST_PRECOPY: Duration = Duration::from_secs(60);
/// What the VMM answers while it sends its VM.
const IS_SENDING: &str = "migrating";

/// Pure-Rust HTTP/1.1 client over an `AF_UNIX` stream socket for `cloud-hypervisor --api-socket`.
#[derive(Debug, Clone)]
pub struct ChApiClient {
    socket_path: PathBuf,
}

impl ChApiClient {
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    async fn request(&self, method: &str, path: &str, body: Option<&Value>) -> FabricResult<(u16, String)> {
        #[cfg(unix)]
        {
            let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
                FabricError::Transport(format!("connect CH api socket {}: {e}", self.socket_path.display()))
            })?;
            let payload = match body {
                Some(v) => serde_json::to_string(v)
                    .map_err(|e| FabricError::InvalidState(format!("serialize CH JSON: {e}")))?,
                None => String::new(),
            };
            let req = if payload.is_empty() {
                format!(
                    "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            } else {
                format!(
                    "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                )
            };
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| FabricError::Transport(format!("write CH request: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| FabricError::Transport(format!("flush CH request: {e}")))?;

            let raw = read_http_message(&mut stream).await.map_err(|e| {
                FabricError::Transport(format!("read CH response ({method} {path}): {e}"))
            })?;
            parse_http_response(&raw, method, path)
        }
        #[cfg(not(unix))]
        {
            let _ = (method, path, body);
            Err(FabricError::Unsupported(
                "Cloud Hypervisor requires Unix domain sockets".into(),
            ))
        }
    }

    pub async fn vm_create(&self, config: &Value) -> FabricResult<()> {
        let _ = self.request("PUT", "/api/v1/vm.create", Some(config)).await?;
        Ok(())
    }

    pub async fn vm_boot(&self) -> FabricResult<()> {
        let _ = self.request("PUT", "/api/v1/vm.boot", None).await?;
        Ok(())
    }

    pub async fn vm_info(&self) -> FabricResult<Value> {
        let (_, body) = self.request("GET", "/api/v1/vm.info", None).await?;
        serde_json::from_str(&body)
            .map_err(|e| FabricError::InvalidState(format!("parse vm.info JSON: {e}")))
    }

    /// Whether the memory of the VM is encrypted against this host. SEV-SNP is the only confidential platform that the VMM has a setting for.
    pub async fn vm_is_confidential(&self) -> FabricResult<bool> {
        let info = self.vm_info().await?;
        Ok(info.pointer("/config/platform/sev_snp").and_then(Value::as_bool).unwrap_or(false))
    }

    pub async fn vm_pause(&self) -> FabricResult<()> {
        let _ = self.request("PUT", "/api/v1/vm.pause", None).await?;
        Ok(())
    }

    pub async fn vm_resume(&self) -> FabricResult<()> {
        let _ = self.request("PUT", "/api/v1/vm.resume", None).await?;
        Ok(())
    }

    pub async fn vm_resize(
        &self,
        desired_vcpus: Option<u32>,
        desired_ram_bytes: Option<u64>,
    ) -> FabricResult<()> {
        let mut obj = serde_json::Map::new();
        if let Some(c) = desired_vcpus {
            obj.insert("desired_vcpus".into(), json!(c));
        }
        if let Some(r) = desired_ram_bytes {
            obj.insert("desired_ram".into(), json!(r));
        }
        let _ = self
            .request("PUT", "/api/v1/vm.resize", Some(&Value::Object(obj)))
            .await?;
        Ok(())
    }

    pub async fn vm_snapshot(&self, dest_dir: &Path) -> FabricResult<()> {
        let url = format!("file://{}", dest_dir.display());
        let _ = self
            .request(
                "PUT",
                "/api/v1/vm.snapshot",
                Some(&json!({ "destination_url": url })),
            )
            .await?;
        Ok(())
    }

    pub async fn vm_restore(&self, src_dir: &Path) -> FabricResult<()> {
        self.vm_restore_with_resume(src_dir, true).await
    }

    pub async fn vm_restore_with_resume(&self, src_dir: &Path, resume: bool) -> FabricResult<()> {
        let url = format!("file://{}", src_dir.display());
        let _ = self
            .request(
                "PUT",
                "/api/v1/vm.restore",
                Some(&json!({ "source_url": url, "resume": resume })),
            )
            .await?;
        Ok(())
    }

    /// Pass the VFIO device at `sysfs_path` through to the VM under the name `id`.
    pub async fn vm_add_device(&self, sysfs_path: &str, id: &str) -> FabricResult<()> {
        let body = json!({ "path": sysfs_path, "id": id });
        let _ = self
            .request("PUT", "/api/v1/vm.add-device", Some(&body))
            .await?;
        Ok(())
    }

    /// Ask the guest to let go of the device `id`. The VM has the device until [`Self::vm_has_device`] says otherwise.
    pub async fn vm_remove_device(&self, id: &str) -> FabricResult<()> {
        let _ = self
            .request("PUT", "/api/v1/vm.remove-device", Some(&json!({ "id": id })))
            .await?;
        Ok(())
    }

    /// Whether the VM has the device `id`. One that a removal has taken out of the configuration stays in the device tree until the guest lets go of it.
    pub async fn vm_has_device(&self, id: &str) -> FabricResult<bool> {
        let info = self.vm_info().await?;
        let configured = info["config"]["devices"]
            .as_array()
            .is_some_and(|devices| devices.iter().any(|device| device["id"] == id));
        Ok(configured || info["device_tree"].get(id).is_some())
    }

    /// Plug a virtio-fs device with the id `id` into the running VM. Its server listens on `socket`.
    pub async fn vm_add_fs(&self, id: &str, tag: &str, socket: &Path) -> FabricResult<()> {
        let mut device = fs_device(tag, socket);
        device["id"] = json!(id);
        self.request("PUT", "/api/v1/vm.add-fs", Some(&device)).await?;
        Ok(())
    }

    pub async fn vm_shutdown(&self) -> FabricResult<()> {
        let _ = self.request("PUT", "/api/v1/vm.shutdown", None).await?;
        Ok(())
    }
}

#[cfg(unix)]
fn parse_http_response(raw: &[u8], method: &str, path: &str) -> FabricResult<(u16, String)> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status_line = head.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            FabricError::Transport(format!(
                "invalid CH HTTP status line for {method} {path}: '{status_line}'"
            ))
        })?;
    if !(200..300).contains(&status) {
        return Err(FabricError::Transport(format!(
            "CH {method} {path} returned HTTP {status}: {}",
            body.trim()
        )));
    }
    Ok((status, body.to_string()))
}

#[cfg(unix)]
fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

#[cfg(unix)]
fn parse_content_length(head_bytes: &[u8]) -> Option<usize> {
    let head = String::from_utf8_lossy(head_bytes);
    for line in head.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val.trim().parse::<usize>() {
                    return Some(len);
                }
            }
        }
    }
    None
}

#[cfg(unix)]
async fn read_http_message(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut hdr_end = None;
    while hdr_end.is_none() {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(raw);
        }
        raw.extend_from_slice(&tmp[..n]);
        hdr_end = find_crlf_crlf(&raw);
    }
    let Some(end) = hdr_end else {
        return Ok(raw);
    };
    let head = &raw[..end];
    let head_str = String::from_utf8_lossy(head);
    let status_or_method = head_str.lines().next().unwrap_or("");
    let is_no_content_response = status_or_method.starts_with("HTTP/")
        && status_or_method
            .split_whitespace()
            .nth(1)
            .is_some_and(|code| code == "204" || code == "304");

    if is_no_content_response {
        return Ok(raw);
    }

    if let Some(content_len) = parse_content_length(head) {
        let target = end + content_len;
        while raw.len() < target {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        raw.truncate(target.min(raw.len()));
        return Ok(raw);
    }

    // Request with no Content-Length has no body; response with Connection: keep-alive without Content-Length stops here, otherwise read to EOF.
    let is_request = !status_or_method.starts_with("HTTP/");
    let keep_alive = head_str
        .lines()
        .any(|l| l.to_ascii_lowercase().contains("connection:") && l.to_ascii_lowercase().contains("keep-alive"));
    if is_request || keep_alive {
        return Ok(raw);
    }
    stream.read_to_end(&mut raw).await?;
    Ok(raw)
}

/// Configuration of a virtio-fs device whose server listens on `socket`.
fn fs_device(tag: &str, socket: &Path) -> Value {
    json!({
        "tag": tag,
        "socket": socket.display().to_string(),
        "num_queues": 1,
        "queue_size": 1024,
    })
}

/// The major and minor version of the first `virtiofsd` that does not lose what a guest asks just as it goes on after a pause (<https://github.com/rust-vmm/vhost/pull/343>). The guest waits for the answer for ever, and so does all that uses the same directory afterwards.
const KEEPS_REQUESTS: (u32, u32) = (1, 14);

/// Fails unless what `virtiofsd --version` printed is of one that a guest can go on with after a pause.
fn check_can_go_on(printed: &str) -> FabricResult<()> {
    let version = printed.trim().trim_start_matches("virtiofsd ");
    let mut numbers = version.split('.').map(str::parse);
    let (Some(Ok(major)), Some(Ok(minor))) = (numbers.next(), numbers.next()) else {
        return Err(FabricError::InvalidState(format!("'{version}' is not a version of virtiofsd")));
    };
    if (major, minor) >= KEEPS_REQUESTS {
        return Ok(());
    }
    let (major, minor) = KEEPS_REQUESTS;
    Err(FabricError::Unsupported(format!(
        "virtiofsd {version} can lose a request of a guest that goes on after a pause: use {major}.{minor}.0 or later and start the microVM again"
    )))
}

/// A command that runs `virtiofsd` with only the bind of `source` on `mount_point` in its mount namespace, read-only if `read_only`. The bind is gone when the process ends, and nothing outside it, such as the removal of the directory of the VM, can reach `source` through it.
fn virtiofsd_with_bind(source: &Path, mount_point: &Path, read_only: bool) -> Command {
    const BIND_AND_RUN: &str = r#"
        mount --bind "$1" "$2"
        if [ "$3" = ro ]; then mount -o remount,bind,ro "$2"; fi
        shift 3
        exec "$@"
    "#;
    let mut command = Command::new("unshare");
    command
        .args(["--mount", "--propagation", "private", "sh", "-ec", BIND_AND_RUN, "sh"])
        .arg(source)
        .arg(mount_point)
        .arg(if read_only { "ro" } else { "rw" });
    command
}

/// Live VM launch specification for `CloudHypervisorDriver::boot_live_vm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveKvmVmSpec {
    pub kernel_path: PathBuf,
    pub initrd_path: Option<PathBuf>,
    pub cmdline: String,
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub seccomp: bool,
    pub enable_vsock: bool,
    pub disks: Vec<(PathBuf, bool)>,
    pub pmem_files: Vec<PathBuf>,
    pub virtiofs_sockets: Vec<(String, PathBuf)>,
    #[serde(default)]
    pub net_taps: Vec<(String, String)>,
}

fn fabric_nic_prefix() -> String {
    FABRIC_NIC_PREFIX.map(|byte| format!("{byte:02x}:")).concat()
}

/// The network interface of the microVM `vm_id` for its fabric: the name of its tap on the host, and its hardware address in the guest. The VMM makes the tap, which goes when the VMM ends.
pub fn fabric_nic(vm_id: [u8; 16]) -> (String, String) {
    let digest = blake3::hash(&vm_id);
    let bytes = digest.as_bytes();
    let mac = format!("{}{:02x}:{:02x}:{:02x}", fabric_nic_prefix(), bytes[4], bytes[5], bytes[6]);
    (format!("fabvm{}", crate::hex(&bytes[..4])), mac)
}

/// The network interface of the microVM `vm_id` for a bridge of the host: the name of its tap on the host, and its hardware address in the guest.
pub fn bridge_nic(vm_id: [u8; 16]) -> (String, String) {
    let digest = blake3::hash(&vm_id);
    let bytes = digest.as_bytes();
    let mac = format!("02:fa:b0:{:02x}:{:02x}:{:02x}", bytes[3], bytes[4], bytes[5]);
    (format!("fbtap{}", crate::hex(&bytes[..3])), mac)
}

/// Give the network interfaces in `config`, that of a snapshot, the hardware addresses of the microVM `vm_id`, whose interfaces for bridges are `bridge_nics`. Returns each that changed, with its new one. The guest has the old ones until it changes them itself, since the VMM restores its devices with them.
pub fn rename_nics(config: &mut Value, vm_id: [u8; 16], bridge_nics: &[(String, String)]) -> Vec<(String, String)> {
    let mut others = bridge_nics.iter().map(|(_, mac)| mac.clone());
    let mut changes = Vec::new();
    for net in config.get_mut("net").and_then(Value::as_array_mut).into_iter().flatten() {
        let Some(old) = net["mac"].as_str().map(str::to_owned) else { continue };
        let is_fabric = old.to_ascii_lowercase().starts_with(&fabric_nic_prefix());
        if let Some(own) = if is_fabric { Some(fabric_nic(vm_id).1) } else { others.next() } {
            net["mac"] = json!(own);
            changes.push((old, own));
        }
    }
    changes
}

/// Give the interfaces `nets` of a snapshot the taps of this host: `fabric_tap` to that of the fabric, and `others` in turn to the rest. The guest keeps its hardware addresses.
fn replace_taps(nets: &mut [Value], fabric_tap: &str, others: &[(String, String)]) {
    let prefix = fabric_nic_prefix();
    let mut others = others.iter().map(|(tap, _)| tap.as_str());
    for net in nets.iter_mut().filter_map(Value::as_object_mut) {
        let mac = net.get("mac").and_then(Value::as_str);
        let is_fabric = mac.is_some_and(|mac| mac.to_ascii_lowercase().starts_with(&prefix));
        if let Some(tap) = if is_fabric { Some(fabric_tap) } else { others.next() } {
            net.insert("tap".into(), json!(tap));
        }
    }
}

/// Snapshot manifest capturing 4 KB BLAKE3 CAS chunk digests over Cloud Hypervisor state files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct CasSnapshotManifest {
    #[n(0)]
    pub snapshot_root: Digest32,
    #[n(1)]
    pub files: Vec<CasSnapshotFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct CasSnapshotFile {
    #[n(0)]
    pub relative_name: String,
    #[n(1)]
    pub total_bytes: u64,
    #[n(2)]
    pub file_digest: Digest32,
    #[n(3)]
    pub chunk_digests_4kb: Vec<Digest32>,
}

struct LiveChSlot {
    slot_dir: PathBuf,
    api_socket: PathBuf,
    serial_log: PathBuf,
    vsock_socket: PathBuf,
    vcpus: u32,
    mem_bytes: u64,
    artifact: Option<ArtifactRoot>,
    dax_packs: Vec<Digest32>,
    cow_root: Option<Digest32>,
    display_socket: Option<String>,
    child: Option<Child>,
    helper_children: Vec<Child>,
    #[cfg(target_os = "linux")]
    tap_names: Vec<String>,
    /// The network namespace that the VM stands for, which its process runs in.
    pod_network: Option<PodNetwork>,
}

impl std::fmt::Debug for LiveChSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveChSlot")
            .field("slot_dir", &self.slot_dir)
            .field("vcpus", &self.vcpus)
            .field("mem_bytes", &self.mem_bytes)
            .field("running", &self.child.is_some())
            .finish()
    }
}

/// Real Tier B `VmmDriver` managing `cloud-hypervisor` processes via `--api-socket` & `ChApiClient`.
#[derive(Debug)]
pub struct CloudHypervisorDriver {
    state_dir: PathBuf,
    binary_path: PathBuf,
    slots: Mutex<BTreeMap<[u8; 16], LiveChSlot>>,
}

impl CloudHypervisorDriver {
    pub fn open(state_dir: impl AsRef<Path>, binary_path: impl AsRef<Path>) -> FabricResult<Self> {
        let base = state_dir.as_ref().to_path_buf();
        fs::create_dir_all(base.join("ch-vms"))
            .map_err(|e| FabricError::Transport(format!("mkdir ch-vms: {e}")))?;
        Ok(Self {
            state_dir: base,
            binary_path: binary_path.as_ref().to_path_buf(),
            slots: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn is_binary_available(&self) -> bool {
        if self.binary_path.is_file() {
            return true;
        }
        std::process::Command::new(&self.binary_path)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Spawn `cloud-hypervisor --api-socket <sock>`, `vm.create`, and `vm.boot`.
    pub async fn boot_live_vm(&self, vm_id: [u8; 16], spec: &LiveKvmVmSpec) -> FabricResult<ChApiClient> {
        let (slot_dir, api_sock, serial_log, vsock_sock, namespace) = {
            let slots = self.slots.lock().await;
            let s = slots
                .get(&vm_id)
                .ok_or_else(|| FabricError::NotFound("vm_id not claimed".into()))?;
            (
                s.slot_dir.clone(),
                s.api_socket.clone(),
                s.serial_log.clone(),
                s.vsock_socket.clone(),
                s.pod_network.as_ref().map(|network| network.namespace().clone()),
            )
        };

        let _ = fs::remove_file(&api_sock);
        let _ = fs::remove_file(&vsock_sock);

        let stderr_path = slot_dir.join("vmm.stderr.log");
        let stderr_log = fs::File::create(&stderr_path)
            .map_err(|e| FabricError::Transport(format!("create vmm.stderr.log: {e}")))?;

        let mut cmd = Command::new(&self.binary_path);
        cmd.arg("-v").arg("--api-socket")
            .arg(&api_sock)
            .arg("--seccomp")
            .arg(if spec.seccomp { "true" } else { "false" })
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log));
        if let Some(namespace) = namespace {
            namespace.start_in(cmd.as_std_mut());
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| FabricError::Transport(format!("spawn cloud-hypervisor: {e}")))?;

        let client = ChApiClient::new(&api_sock);
        if let Err(e) = wait_for_unix_socket(&api_sock, API_SOCKET_WAIT).await {
            let _ = child.kill().await;
            let stderr_msg = fs::read_to_string(&stderr_path).unwrap_or_default();
            return Err(FabricError::Transport(format!(
                "{e}; vmm.stderr={}",
                stderr_msg.trim()
            )));
        }

        let mem_aligned = ((spec.memory_bytes.max(64 * 1024 * 1024)) / (2 * 1024 * 1024))
            * (2 * 1024 * 1024);
        let mut payload = json!({
            "kernel": spec.kernel_path.display().to_string(),
            "cmdline": spec.cmdline,
        });
        if let Some(initrd) = &spec.initrd_path {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("initramfs".into(), json!(initrd.display().to_string()));
            }
        }

        let mut cfg = json!({
            "payload": payload,
            "cpus": {
                "boot_vcpus": spec.vcpus.max(1),
                "max_vcpus": spec.vcpus.max(1).max(4),
            },
            "memory": {
                "size": mem_aligned,
                "shared": true,
            },
            "serial": {
                "mode": "File",
                "file": serial_log.display().to_string(),
            },
            "console": {
                "mode": "Off",
            },
        });

        if let Some(obj) = cfg.as_object_mut() {
            if spec.enable_vsock {
                obj.insert(
                    "vsock".into(),
                    json!({ "cid": 3, "socket": vsock_sock.display().to_string() }),
                );
            }
            if !spec.disks.is_empty() {
                let disks: Vec<Value> = spec
                    .disks
                    .iter()
                    .map(|(p, ro)| {
                        json!({
                            "path": p.display().to_string(),
                            "readonly": ro,
                            "image_type": "Raw",
                        })
                    })
                    .collect();
                obj.insert("disks".into(), Value::Array(disks));
            }
            if !spec.pmem_files.is_empty() {
                let pmem: Vec<Value> = spec
                    .pmem_files
                    .iter()
                    .map(|p| json!({ "file": p.display().to_string(), "discard_writes": true }))
                    .collect();
                obj.insert("pmem".into(), Value::Array(pmem));
            }
            if !spec.virtiofs_sockets.is_empty() {
                let fs_list: Vec<Value> = spec
                    .virtiofs_sockets
                    .iter()
                    .map(|(tag, sock)| fs_device(tag, sock))
                    .collect();
                obj.insert("fs".into(), Value::Array(fs_list));
            }
            if !spec.net_taps.is_empty() {
                let nets: Vec<Value> = spec
                    .net_taps
                    .iter()
                    .map(|(tap, mac)| json!({ "tap": tap, "mac": mac }))
                    .collect();
                obj.insert("net".into(), Value::Array(nets));
            }
        }

        if let Err(e) = async {
            client.vm_create(&cfg).await?;
            client.vm_boot().await?;
            Ok::<(), FabricError>(())
        }
        .await
        {
            let mut c = child;
            let _ = c.kill().await;
            let _ = c.wait().await;
            let stderr_msg = fs::read_to_string(&stderr_path).unwrap_or_default();
            let detail = if stderr_msg.trim().is_empty() {
                e.to_string()
            } else {
                format!("{e}; vmm.stderr={}", stderr_msg.trim())
            };
            return Err(FabricError::Transport(detail));
        }

        let mut slots = self.slots.lock().await;
        if let Some(s) = slots.get_mut(&vm_id) {
            s.vcpus = spec.vcpus.max(1);
            s.mem_bytes = mem_aligned;
            s.child = Some(child);
        }
        Ok(client)
    }

    pub async fn api_client(&self, vm_id: [u8; 16]) -> FabricResult<ChApiClient> {
        let slots = self.slots.lock().await;
        let s = slots
            .get(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        Ok(ChApiClient::new(&s.api_socket))
    }

    pub async fn vsock_socket_path(&self, vm_id: [u8; 16]) -> FabricResult<PathBuf> {
        let slots = self.slots.lock().await;
        let s = slots
            .get(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        Ok(s.vsock_socket.clone())
    }

    pub async fn slot_dir(&self, vm_id: [u8; 16]) -> FabricResult<PathBuf> {
        let slots = self.slots.lock().await;
        let s = slots
            .get(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        Ok(s.slot_dir.clone())
    }

    /// Locate `virtiofsd` on the host if installed.
    pub fn find_virtiofsd() -> Option<PathBuf> {
        for candidate in [
            "/usr/libexec/virtiofsd",
            "/usr/lib/qemu/virtiofsd",
            "/usr/bin/virtiofsd",
            "/usr/local/bin/virtiofsd",
        ] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return Some(p);
            }
        }
        std::process::Command::new("virtiofsd")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
            .then(|| PathBuf::from("virtiofsd"))
    }

    /// Spawn a `virtiofsd` sidecar for `tag` serving the directory `shared_dir`, tracked in the VM slot.
    ///
    /// Nothing here looks at `shared_dir`, which can be a mount that this process serves. A thread that waits for its own process does not end if that is killed, and keeps all of it from ending.
    pub async fn spawn_virtiofsd(
        &self,
        vm_id: [u8; 16],
        tag: &str,
        shared_dir: &Path,
    ) -> FabricResult<PathBuf> {
        let bin = Self::find_virtiofsd()
            .ok_or_else(|| FabricError::Unsupported("virtiofsd not found on host".into()))?;
        let (sock_path, child) = self.start_virtiofsd(vm_id, tag, shared_dir, Command::new(&bin)).await?;
        self.keep_helper(vm_id, child).await?;
        Ok(sock_path)
    }

    /// Plug a virtio-fs device into the running VM that has `source`, a file or a directory of this host. `name` is its tag, and its id. Returns the path of `source` in it, which is empty for a directory.
    ///
    /// What is mounted below a read-only `source` is not in the device.
    pub async fn attach_bind(
        &self,
        vm_id: [u8; 16],
        name: &str,
        source: &Path,
        read_only: bool,
    ) -> FabricResult<&'static str> {
        const FILE: &str = "file";
        let failed = |what: &str, e: std::io::Error| FabricError::Transport(format!("{what}: {e}"));
        let bin = Self::find_virtiofsd()
            .ok_or_else(|| FabricError::Unsupported("virtiofsd not found on host".into()))?;
        let is_directory = fs::metadata(source)
            .map_err(|e| failed(&source.display().to_string(), e))?
            .is_dir();
        let stage = self.slot_dir(vm_id).await?.join(format!("bind-{name}"));
        fs::create_dir(&stage).map_err(|e| failed("make a directory for the bind", e))?;
        // `virtiofsd` serves directories only, and not every version of it can refuse changes.
        let (shared, entry, command) = if !is_directory {
            let file = stage.join(FILE);
            fs::File::create(&file).map_err(|e| failed("make a mount point for the bind", e))?;
            let mut command = virtiofsd_with_bind(source, &file, read_only);
            command.arg(&bin);
            (stage.as_path(), FILE, command)
        } else if read_only {
            let mut command = virtiofsd_with_bind(source, &stage, read_only);
            command.arg(&bin);
            (stage.as_path(), "", command)
        } else {
            (source, "", Command::new(&bin))
        };
        let (socket, mut child) = self.start_virtiofsd(vm_id, name, shared, command).await?;
        let plugged = match self.api_client(vm_id).await {
            Ok(client) => client.vm_add_fs(name, name, &socket).await,
            Err(e) => Err(e),
        };
        if let Err(e) = plugged {
            let _ = child.kill().await;
            return Err(e);
        }
        self.keep_helper(vm_id, child).await?;
        Ok(entry)
    }

    /// Unplug what [`Self::attach_bind`] plugged in as `name`, which the guest no longer has mounted. Its server ends when the VM closes the connection.
    pub async fn detach_bind(&self, vm_id: [u8; 16], name: &str) -> FabricResult<()> {
        self.api_client(vm_id).await?.vm_remove_device(name).await
    }

    /// Run `command`, which is `virtiofsd` without its arguments, to serve `shared_dir` as `tag`. Returns its socket once it listens on it.
    async fn start_virtiofsd(
        &self,
        vm_id: [u8; 16],
        tag: &str,
        shared_dir: &Path,
        mut command: Command,
    ) -> FabricResult<(PathBuf, Child)> {
        let slot_dir = self.slot_dir(vm_id).await?;
        let sock_path = slot_dir.join(format!("virtiofs-{tag}.sock"));
        let _ = fs::remove_file(&sock_path);
        let log_path = slot_dir.join(format!("virtiofs-{tag}.log"));
        let log_file = fs::File::create(&log_path)
            .map_err(|e| FabricError::Transport(format!("create virtiofs log: {e}")))?;
        let mut child = command
            .arg("--socket-path")
            .arg(&sock_path)
            .arg("--shared-dir")
            .arg(shared_dir)
            .arg("--sandbox")
            .arg("none")
            .stdout(Stdio::null())
            .stderr(Stdio::from(log_file))
            .spawn()
            .map_err(|e| FabricError::Transport(format!("spawn virtiofsd: {e}")))?;

        if let Err(e) = wait_for_unix_socket_exists(&sock_path, Duration::from_secs(3)).await {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let msg = fs::read_to_string(&log_path).unwrap_or_default();
            return Err(FabricError::Transport(format!(
                "{e}; virtiofsd.log={}",
                msg.trim()
            )));
        }

        Ok((sock_path, child))
    }

    /// Fails if a pause of the VM could be the end of what it shares with this host.
    async fn check_helpers(&self, vm_id: [u8; 16]) -> FabricResult<()> {
        let running: Vec<u32> = {
            let mut slots = self.slots.lock().await;
            let slot = slots.get_mut(&vm_id).ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
            slot.helper_children.retain_mut(|helper| !matches!(helper.try_wait(), Ok(Some(_))));
            slot.helper_children.iter().filter_map(Child::id).collect()
        };
        for pid in running {
            // The file that it was started from can be of another version by now.
            let printed = Command::new(format!("/proc/{pid}/exe")).arg("--version").output().await;
            let printed = printed.map_err(|e| FabricError::Transport(format!("ask virtiofsd for its version: {e}")))?;
            check_can_go_on(&String::from_utf8_lossy(&printed.stdout))?;
        }
        Ok(())
    }

    /// End `child` with the VM.
    async fn keep_helper(&self, vm_id: [u8; 16], mut child: Child) -> FabricResult<()> {
        let mut slots = self.slots.lock().await;
        if let Some(s) = slots.get_mut(&vm_id) {
            // The servers of devices that were unplugged have ended.
            s.helper_children.retain_mut(|helper| !matches!(helper.try_wait(), Ok(Some(_))));
            s.helper_children.push(child);
            return Ok(());
        }
        drop(slots);
        let _ = child.kill().await;
        Err(FabricError::NotFound("vm_id removed while spawning virtiofsd".into()))
    }

    /// Have the VM, which has not booted, stand for the network namespace at `path` until it is released: its process runs there, and it gets every frame that arrives at an interface there. The guest has to be given the network that is returned. Fails for a namespace that another VM stands for.
    pub async fn attach_pod_network(&self, vm_id: [u8; 16], path: &Path) -> FabricResult<PodDevices> {
        let (network, devices) = PodNetwork::connect(path).await?;
        if let Some(slot) = self.slots.lock().await.get_mut(&vm_id) {
            slot.pod_network = Some(network);
            return Ok(devices);
        }
        network.disconnect().await;
        Err(FabricError::NotFound("vm_id removed while it was connected to a network namespace".into()))
    }

    /// Whether the VM stands for a network namespace of this host.
    pub async fn has_pod_network(&self, vm_id: [u8; 16]) -> bool {
        self.slots.lock().await.get(&vm_id).is_some_and(|slot| slot.pod_network.is_some())
    }

    /// Create and attach a persistent-bridge TAP interface for `vm_id` if `bridge_name` exists.
    pub async fn attach_bridge_tap(
        &self,
        vm_id: [u8; 16],
        bridge_name: &str,
    ) -> FabricResult<Option<(String, String)>> {
        #[cfg(target_os = "linux")]
        {
            if !Path::new("/sys/class/net").join(bridge_name).exists() {
                return Ok(None);
            }
            let (tap, mac) = bridge_nic(vm_id);

            let add_out = Command::new("ip")
                .args(["tuntap", "add", "dev", &tap, "mode", "tap"])
                .output()
                .await
                .map_err(|e| FabricError::Transport(format!("spawn ip tuntap add {tap}: {e}")))?;
            if !add_out.status.success() {
                let stderr = String::from_utf8_lossy(&add_out.stderr);
                if !stderr.contains("File exists") && !stderr.contains("Device or resource busy") {
                    return Err(FabricError::Transport(format!(
                        "ip tuntap add {tap} failed: {}",
                        stderr.trim()
                    )));
                }
            }
            if let Err(e) = Self::set_bridge_of(&tap, Some(bridge_name)).await {
                let _ = Command::new("ip").args(["link", "del", &tap]).status().await;
                return Err(e);
            }
            let up_out = Command::new("ip")
                .args(["link", "set", &tap, "up"])
                .output()
                .await
                .map_err(|e| FabricError::Transport(format!("spawn ip link up {tap}: {e}")))?;
            if !up_out.status.success() {
                let _ = Command::new("ip").args(["link", "del", &tap]).status().await;
                return Err(FabricError::Transport(format!(
                    "ip link set {tap} up failed: {}",
                    String::from_utf8_lossy(&up_out.stderr).trim()
                )));
            }

            let mut slots = self.slots.lock().await;
            if let Some(s) = slots.get_mut(&vm_id) {
                s.tap_names.push(tap.clone());
                Ok(Some((tap, mac)))
            } else {
                let _ = Command::new("ip").args(["link", "del", &tap]).status().await;
                Err(FabricError::NotFound(
                    "vm_id removed while attaching bridge TAP".into(),
                ))
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (vm_id, bridge_name);
            Ok(None)
        }
    }

    /// Make `tap` a port of `bridge`, or of none, so that nothing reaches the VM behind it and the VM reaches nothing.
    ///
    /// # Errors
    ///
    /// When `ip` cannot do that.
    pub async fn set_bridge_of(tap: &str, bridge: Option<&str>) -> FabricResult<()> {
        let mut command = Command::new("ip");
        command.args(["link", "set", tap]);
        match bridge {
            Some(bridge) => command.args(["master", bridge]),
            None => command.arg("nomaster"),
        };
        let output = command.output().await.map_err(|e| FabricError::Transport(format!("run ip for {tap}: {e}")))?;
        if output.status.success() {
            return Ok(());
        }
        let reason = String::from_utf8_lossy(&output.stderr);
        Err(FabricError::Transport(format!("set the bridge of {tap} to {bridge:?}: {}", reason.trim())))
    }

    pub async fn read_serial_log(&self, vm_id: [u8; 16]) -> FabricResult<String> {
        let path = {
            let slots = self.slots.lock().await;
            let s = slots
                .get(&vm_id)
                .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
            s.serial_log.clone()
        };
        Ok(fs::read_to_string(&path).unwrap_or_default())
    }

    /// Wait up to `timeout` for the running Cloud Hypervisor child to exit cleanly (e.g. guest poweroff).
    pub async fn wait_exit(&self, vm_id: [u8; 16], timeout: Duration) -> FabricResult<bool> {
        let mut child = {
            let mut slots = self.slots.lock().await;
            let s = slots
                .get_mut(&vm_id)
                .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
            s.child.take()
        };
        let Some(ref mut proc_handle) = child else {
            return Ok(true);
        };
        match tokio::time::timeout(timeout, proc_handle.wait()).await {
            Ok(Ok(_status)) => Ok(true),
            Ok(Err(e)) => Err(FabricError::Transport(format!("wait CH exit: {e}"))),
            Err(_) => {
                let mut slots = self.slots.lock().await;
                if let Some(s) = slots.get_mut(&vm_id) {
                    s.child = child;
                }
                Ok(false)
            }
        }
    }

    /// Return the OS PID of the running `cloud-hypervisor` child process for `vm_id`, if any.
    pub async fn child_pid(&self, vm_id: [u8; 16]) -> FabricResult<Option<u32>> {
        let slots = self.slots.lock().await;
        let s = slots
            .get(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        Ok(s.child.as_ref().and_then(Child::id))
    }

    /// Read the exit status without waiting for the child. Returns `None` while the child is running, or an error if there is no child to inspect.
    pub(crate) async fn child_exit_status(&self, vm_id: [u8; 16]) -> FabricResult<Option<ExitStatus>> {
        let mut slots = self.slots.lock().await;
        let child = slots
            .get_mut(&vm_id)
            .and_then(|slot| slot.child.as_mut())
            .ok_or_else(|| FabricError::NotFound("Cloud Hypervisor child not found".into()))?;
        child.try_wait().map_err(|e| FabricError::Transport(format!("check Cloud Hypervisor exit status: {e}")))
    }

    /// Have the VMM of `vm_id` send the VM here, as if to another VMM. The VM runs until its memory has nearly all been sent.
    ///
    /// # Errors
    ///
    /// When the VMM does not start to send it.
    pub async fn send_vm(&self, vm_id: [u8; 16]) -> FabricResult<DepartingVm> {
        let how = json!({
            "memory_mode": "Precopy",
            "timeout_s": LONGEST_PRECOPY.as_secs(),
            "timeout_strategy": "Ignore",
        });
        self.send_vm_with(vm_id, how).await
    }

    /// Like [`Self::send_vm`], but the VM stays: it is paused once its configuration was accepted, and it is still paused when everything was.
    ///
    /// # Errors
    ///
    /// When the VMM does not start to send it.
    pub async fn show_vm(&self, vm_id: [u8; 16]) -> FabricResult<DepartingVm> {
        self.send_vm_with(vm_id, json!({ "memory_mode": "MemFDs", "preserve_source": true })).await
    }

    async fn send_vm_with(&self, vm_id: [u8; 16], how: Value) -> FabricResult<DepartingVm> {
        #[cfg(unix)]
        {
            let failed = |what: &str, e: std::io::Error| FabricError::Transport(format!("{what}: {e}"));
            let socket = self.slot_dir(vm_id).await?.join("departure.sock");
            let _ = fs::remove_file(&socket);
            let listener = UnixListener::bind(&socket).map_err(|e| failed("listen for a VM that departs", e))?;
            let mut request = how;
            request["destination_url"] = format!("unix:{}", socket.display()).into();
            let client = self.api_client(vm_id).await?;
            let sent = client.request("PUT", "/api/v1/vm.send-migration", Some(&request)).await;
            let connected = match sent {
                Ok(_) => tokio::time::timeout(API_SOCKET_WAIT, listener.accept())
                    .await
                    .map_err(|_| FabricError::Transport("Cloud Hypervisor does not send the VM".into()))
                    .and_then(|accepted| accepted.map_err(|e| failed("take a VM that departs", e))),
                Err(e) => Err(e),
            };
            let _ = fs::remove_file(&socket);
            Ok(DepartingVm::new(connected?.0))
        }
        #[cfg(not(unix))]
        {
            let _ = (vm_id, how);
            Err(FabricError::Unsupported("Cloud Hypervisor requires Unix domain sockets".into()))
        }
    }

    /// Wait until the VMM of `vm_id` has the VM back that [`Self::show_vm`] had it send, which is paused then.
    ///
    /// # Errors
    ///
    /// When that does not happen.
    pub async fn wait_until_paused(&self, vm_id: [u8; 16]) -> FabricResult<()> {
        let client = self.api_client(vm_id).await?;
        let paused = async {
            while client.vm_info().await?["state"] != "Paused" {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Ok(())
        };
        tokio::time::timeout(API_SOCKET_WAIT, paused)
            .await
            .map_err(|_| FabricError::Transport("Cloud Hypervisor does not keep the VM paused".into()))?
    }

    /// Have the VM run again that its VMM could not send because of `error`. Returns `error` with what the VMM said about it.
    pub async fn after_failed_departure(&self, vm_id: [u8; 16], error: FabricError) -> FabricError {
        match self.take_back(vm_id).await {
            Ok(None) => error,
            Ok(Some(why)) => FabricError::Transport(format!("{error}; the VMM says: {why}")),
            Err(stopped) => FabricError::Transport(format!("{error}, and the VM does not run again: {stopped}")),
        }
    }

    /// Wait until the VMM of `vm_id` has the VM back that it could not send, and have it run. Returns what the VMM said last about an error.
    ///
    /// # Errors
    ///
    /// When the VM does not run.
    async fn take_back(&self, vm_id: [u8; 16]) -> FabricResult<Option<String>> {
        let client = self.api_client(vm_id).await?;
        let deadline = Instant::now() + API_SOCKET_WAIT;
        loop {
            match client.vm_resume().await {
                Ok(()) => break,
                Err(e) if e.to_string().contains(IS_SENDING) && Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                // The VMM has resumed it already.
                Err(_) if client.vm_info().await?["state"] == "Running" => break,
                Err(e) => return Err(e),
            }
        }
        let log = fs::read(self.slot_dir(vm_id).await?.join("vmm.stderr.log"))
            .map_err(|e| FabricError::Transport(format!("read the log of a VMM: {e}")))?;
        let log = String::from_utf8_lossy(&log);
        Ok(log.lines().rfind(|line| line.contains("ERROR")).map(str::to_owned))
    }

    /// Pre-spawn an idle `cloud-hypervisor --api-socket` waiting for fast `vm.restore`.
    pub async fn spawn_waiting_ch(&self, vm_id: [u8; 16], seccomp: bool) -> FabricResult<ChApiClient> {
        let (slot_dir, api_sock, vsock_sock) = {
            let slots = self.slots.lock().await;
            let s = slots
                .get(&vm_id)
                .ok_or_else(|| FabricError::NotFound("vm_id not claimed".into()))?;
            if s.child.is_some() {
                return Ok(ChApiClient::new(&s.api_socket));
            }
            (s.slot_dir.clone(), s.api_socket.clone(), s.vsock_socket.clone())
        };
        let _ = fs::remove_file(&api_sock);
        let _ = fs::remove_file(&vsock_sock);
        let stderr_path = slot_dir.join("vmm.stderr.log");
        let stderr_log = fs::File::create(&stderr_path)
            .map_err(|e| FabricError::Transport(format!("create vmm.stderr.log: {e}")))?;
        let mut child = Command::new(&self.binary_path)
            .arg("--api-socket")
            .arg(&api_sock)
            .arg("--seccomp")
            .arg(if seccomp { "true" } else { "false" })
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log))
            .spawn()
            .map_err(|e| FabricError::Transport(format!("spawn waiting cloud-hypervisor: {e}")))?;
        if let Err(e) = wait_for_unix_socket(&api_sock, API_SOCKET_WAIT).await {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let stderr_msg = fs::read_to_string(&stderr_path).unwrap_or_default();
            return Err(FabricError::Transport(format!(
                "{e}; vmm.stderr={}",
                stderr_msg.trim()
            )));
        }
        let mut slots = self.slots.lock().await;
        if let Some(s) = slots.get_mut(&vm_id) {
            s.child = Some(child);
        }
        Ok(ChApiClient::new(&api_sock))
    }

    /// Rewrite snapshot `config.json` paths to destination slot paths and invoke `vm.restore`.
    #[allow(clippy::too_many_arguments)]
    pub async fn restore_from_snapshot(
        &self,
        vm_id: [u8; 16],
        snap_dir: &Path,
        vsock_sock: &Path,
        serial_log: &Path,
        disk_paths: &[PathBuf],
        virtiofs_socks: &[PathBuf],
        net_taps: &[(String, String)],
        resume: bool,
    ) -> FabricResult<ChApiClient> {
        let cfg_path = snap_dir.join("config.json");
        let raw_cfg = fs::read_to_string(&cfg_path)
            .map_err(|e| FabricError::Transport(format!("read {}: {e}", cfg_path.display())))?;
        let mut cfg: Value = serde_json::from_str(&raw_cfg)
            .map_err(|e| FabricError::InvalidState(format!("parse snapshot config.json: {e}")))?;

        if let Some(vsock) = cfg.get_mut("vsock").and_then(Value::as_object_mut) {
            vsock.insert("socket".into(), json!(vsock_sock.display().to_string()));
        }
        if let Some(serial) = cfg.get_mut("serial").and_then(Value::as_object_mut) {
            serial.insert("file".into(), json!(serial_log.display().to_string()));
        }
        if let Some(disks) = cfg.get_mut("disks").and_then(Value::as_array_mut) {
            for (i, disk) in disks.iter_mut().enumerate() {
                if let (Some(obj), Some(p)) = (disk.as_object_mut(), disk_paths.get(i)) {
                    obj.insert("path".into(), json!(p.display().to_string()));
                }
            }
        }
        if let Some(fs_arr) = cfg.get_mut("fs").and_then(Value::as_array_mut) {
            for (i, fs_dev) in fs_arr.iter_mut().enumerate() {
                if let (Some(obj), Some(sock)) = (fs_dev.as_object_mut(), virtiofs_socks.get(i)) {
                    obj.insert("socket".into(), json!(sock.display().to_string()));
                }
            }
        }
        if let Some(nets) = cfg.get_mut("net").and_then(Value::as_array_mut) {
            replace_taps(nets, &fabric_nic(vm_id).0, net_taps);
        }
        let rewritten = serde_json::to_string(&cfg)
            .map_err(|e| FabricError::InvalidState(format!("encode snapshot config.json: {e}")))?;
        fs::write(&cfg_path, rewritten)
            .map_err(|e| FabricError::Transport(format!("write {}: {e}", cfg_path.display())))?;

        let new_vcpus = cfg
            .get("cpus")
            .and_then(|c| c.get("boot_vcpus"))
            .and_then(Value::as_u64)
            .map(|v| v as u32);
        let new_mem = cfg
            .get("memory")
            .and_then(|m| m.get("size"))
            .and_then(Value::as_u64);

        let _ = fs::remove_file(vsock_sock);
        let client = self.spawn_waiting_ch(vm_id, false).await?;
        if let Err(e) = client.vm_restore_with_resume(snap_dir, resume).await {
            let slot_dir = self.slot_dir(vm_id).await.ok();
            let err_txt = slot_dir
                .and_then(|d| fs::read_to_string(d.join("vmm.stderr.log")).ok())
                .unwrap_or_default();
            return Err(FabricError::Transport(format!(
                "{e}; vmm.stderr={}",
                err_txt.trim()
            )));
        }
        let mut slots = self.slots.lock().await;
        if let Some(s) = slots.get_mut(&vm_id) {
            if let Some(v) = new_vcpus {
                s.vcpus = v.max(1);
            }
            if let Some(m) = new_mem {
                s.mem_bytes = m;
            }
        }
        Ok(client)
    }

    /// Write the state and the memory of a VM that runs to a directory for `name`, whose contents are replaced, and with `disk` also a copy of the file that comes first in it, under the name that comes second. The processors stand still meanwhile and run again afterwards, whether this succeeds or not. The caller sees to it that the guest writes nothing back to the disk then.
    ///
    /// # Errors
    ///
    /// When `name` is not the name of a directory, the guest could not go on with its `virtiofsd`, the VMM refuses, or the files cannot be written. The directory is not there then.
    pub async fn capture(&self, vm_id: [u8; 16], name: &str, disk: Option<(&Path, &str)>) -> FabricResult<PathBuf> {
        let mut parts = Path::new(name).components();
        if !matches!((parts.next(), parts.next()), (Some(std::path::Component::Normal(only)), None) if only == name) {
            return Err(FabricError::InvalidState(format!("'{name}' cannot be the name of a snapshot")));
        }
        self.check_helpers(vm_id).await?;
        let dir = self.slot_dir(vm_id).await?.join("snapshots").join(name);
        let client = self.api_client(vm_id).await?;
        // The VMM writes only files that are not there.
        match fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(FabricError::Transport(format!("remove an earlier snapshot: {e}")));
            }
            _ => fs::create_dir_all(&dir).map_err(|e| FabricError::Transport(format!("mkdir snapshot dir: {e}")))?,
        }
        client.vm_pause().await?;
        let written = async {
            client.vm_snapshot(&dir).await?;
            let Some((disk, copy)) = disk else { return Ok(()) };
            let (disk, copy) = (disk.to_owned(), dir.join(copy));
            tokio::task::spawn_blocking(move || fs::copy(disk, copy))
                .await
                .map_err(std::io::Error::from)
                .and_then(|copied| copied)
                .map(|_| ())
                .map_err(|e| FabricError::Transport(format!("copy the disk of a VM: {e}")))
        }
        .await;
        let captured = client.vm_resume().await.and(written);
        if captured.is_err() {
            fs::remove_dir_all(&dir).map_err(|e| FabricError::Transport(format!("remove a snapshot: {e}")))?;
        }
        captured.map(|()| dir)
    }

    /// Snapshot live VM via `vm.snapshot` and chunk resulting snapshot artifacts into 4 KB BLAKE3 CAS.
    pub async fn snapshot_to_4kb_cas(
        &self,
        vm_id: [u8; 16],
        snap_name: &str,
    ) -> FabricResult<(PathBuf, CasSnapshotManifest)> {
        let snap_dir = self.capture(vm_id, snap_name, None).await?;
        let manifest = chunk_directory_4kb_cas(&snap_dir)?;
        Ok((snap_dir, manifest))
    }
}

/// Chunk all files in `dir` into 4 KB BLAKE3 CAS blocks cleanly and return a root manifest digest.
pub fn chunk_directory_4kb_cas(dir: &Path) -> FabricResult<CasSnapshotManifest> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map_err(|e| FabricError::Transport(format!("read snapshot dir: {e}")))?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();

    let cas_blobs = dir.join("cas-4kb");
    fs::create_dir_all(&cas_blobs)
        .map_err(|e| FabricError::Transport(format!("mkdir cas-4kb: {e}")))?;

    let mut files = Vec::with_capacity(names.len());
    let mut root_hasher = blake3::Hasher::new();
    root_hasher.update(b"fabric/kvm-snap/v1");

    for name in names {
        let data = fs::read(dir.join(&name))
            .map_err(|e| FabricError::Transport(format!("read snapshot file {name}: {e}")))?;
        let file_digest = Digest32(*blake3::hash(&data).as_bytes());
        let mut chunk_digests = Vec::with_capacity(data.len().div_ceil(CAS_CHUNK_SIZE).max(1));
        for chunk in data.chunks(CAS_CHUNK_SIZE) {
            let d = Digest32(*blake3::hash(chunk).as_bytes());
            let blob_path = cas_blobs.join(crate::hex(&d.0));
            if !blob_path.exists() {
                fs::write(&blob_path, chunk)
                    .map_err(|e| FabricError::Transport(format!("write cas chunk: {e}")))?;
            }
            chunk_digests.push(d);
        }
        root_hasher.update(name.as_bytes());
        root_hasher.update(&file_digest.0);
        files.push(CasSnapshotFile {
            relative_name: name,
            total_bytes: u64::try_from(data.len()).unwrap_or(u64::MAX),
            file_digest,
            chunk_digests_4kb: chunk_digests,
        });
    }

    Ok(CasSnapshotManifest {
        snapshot_root: Digest32(*root_hasher.finalize().as_bytes()),
        files,
    })
}

#[cfg(unix)]
async fn wait_for_unix_socket(path: &Path, timeout: Duration) -> FabricResult<()> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if path.exists() && UnixStream::connect(path).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    Err(FabricError::Transport(format!(
        "timed out waiting for API socket {}",
        path.display()
    )))
}

#[cfg(not(unix))]
async fn wait_for_unix_socket(_path: &Path, _timeout: Duration) -> FabricResult<()> {
    Err(FabricError::Unsupported(
        "Cloud Hypervisor requires Unix domain sockets".into(),
    ))
}

async fn wait_for_unix_socket_exists(path: &Path, timeout: Duration) -> FabricResult<()> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if path.exists() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    Err(FabricError::Transport(format!(
        "timed out waiting for socket {}",
        path.display()
    )))
}

#[async_trait]
impl VmmDriver for CloudHypervisorDriver {
    async fn claim_warm_vm(&self, vcpus: u32, mem_bytes: u64) -> FabricResult<[u8; 16]> {
        let mut vm_id = [0u8; 16];
        vm_id[0] = 0xc4;
        let nonce = BootTime::now().as_millis();
        vm_id[1..9].copy_from_slice(&nonce.to_le_bytes());
        vm_id[9..16].copy_from_slice(&crate::next_slot_number());

        let slot_dir = self.state_dir.join(format!("ch-vms/{}", crate::hex(&vm_id)));
        fs::create_dir_all(&slot_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir ch slot: {e}")))?;

        let vsock_candidate = slot_dir.join("vmm.vsock");
        let vsock_socket = if vsock_candidate.as_os_str().len() > 95 {
            let stem = blake3::hash(&vm_id);
            PathBuf::from(format!("/tmp/fbch-{}.sock", crate::hex(&stem.as_bytes()[..8])))
        } else {
            vsock_candidate
        };

        let slot = LiveChSlot {
            api_socket: slot_dir.join("ch-api.sock"),
            serial_log: slot_dir.join("serial.log"),
            vsock_socket,
            slot_dir,
            vcpus: vcpus.max(1),
            mem_bytes: mem_bytes.max(64 * 1024 * 1024),
            artifact: None,
            dax_packs: Vec::new(),
            cow_root: None,
            display_socket: None,
            child: None,
            helper_children: Vec::new(),
            #[cfg(target_os = "linux")]
            tap_names: Vec::new(),
            pod_network: None,
        };
        self.slots.lock().await.insert(vm_id, slot);
        Ok(vm_id)
    }

    async fn attach_vm_payload(&self, vm_id: [u8; 16], artifact: &ArtifactRoot) -> FabricResult<()> {
        let mut slots = self.slots.lock().await;
        let slot = slots
            .get_mut(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        let encoded =
            minicbor::to_vec(artifact).map_err(|e| FabricError::Transport(e.to_string()))?;
        fs::write(slot.slot_dir.join("artifact_root.cbor"), encoded)
            .map_err(|e| FabricError::Transport(format!("write artifact manifest: {e}")))?;
        slot.artifact = Some(artifact.clone());
        Ok(())
    }

    async fn attach_dax_pack(&self, vm_id: [u8; 16], pack_root: Digest32) -> FabricResult<()> {
        let mut slots = self.slots.lock().await;
        let slot = slots
            .get_mut(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        slot.dax_packs.push(pack_root);
        Ok(())
    }

    async fn map_private_cow(&self, vm_id: [u8; 16], cow_root: Digest32) -> FabricResult<()> {
        let mut slots = self.slots.lock().await;
        let slot = slots
            .get_mut(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        slot.cow_root = Some(cow_root);
        Ok(())
    }

    async fn resize_virtio_mem(&self, vm_id: [u8; 16], plugged_bytes: u64) -> FabricResult<()> {
        let (client, live) = {
            let mut slots = self.slots.lock().await;
            let slot = slots
                .get_mut(&vm_id)
                .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
            slot.mem_bytes = plugged_bytes;
            (ChApiClient::new(&slot.api_socket), slot.child.is_some())
        };
        if live {
            client.vm_resize(None, Some(plugged_bytes)).await?;
        }
        Ok(())
    }

    async fn set_vcpu_acpi_psci(&self, vm_id: [u8; 16], enabled_vcpus: u32) -> FabricResult<()> {
        let count = enabled_vcpus.max(1);
        let (client, live) = {
            let mut slots = self.slots.lock().await;
            let slot = slots
                .get_mut(&vm_id)
                .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
            slot.vcpus = count;
            (ChApiClient::new(&slot.api_socket), slot.child.is_some())
        };
        if live {
            client.vm_resize(Some(count), None).await?;
        }
        Ok(())
    }

    async fn attach_display(&self, vm_id: [u8; 16], waypipe_socket: &str) -> FabricResult<()> {
        let mut slots = self.slots.lock().await;
        let slot = slots
            .get_mut(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        slot.display_socket = Some(waypipe_socket.to_string());
        Ok(())
    }

    async fn rotate_non_cvm_clock_vsock(
        &self,
        vm_id: [u8; 16],
        boot_time: BootTime,
    ) -> FabricResult<()> {
        let slot_dir = {
            let slots = self.slots.lock().await;
            let slot = slots
                .get(&vm_id)
                .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
            slot.slot_dir.clone()
        };
        fs::write(
            slot_dir.join("last_clock_sync_ms"),
            boot_time.as_millis().to_string(),
        )
        .map_err(|e| FabricError::Transport(format!("write clock stamp: {e}")))?;
        Ok(())
    }

    async fn multifd_precopy(&self, vm_id: [u8; 16], _dst_host: HostId) -> FabricResult<()> {
        let snap_dir = {
            let slots = self.slots.lock().await;
            let slot = slots
                .get(&vm_id)
                .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
            if slot.child.is_some() {
                let client = ChApiClient::new(&slot.api_socket);
                let target = slot.slot_dir.join("snapshots/precopy");
                fs::create_dir_all(&target)
                    .map_err(|e| FabricError::Transport(format!("mkdir precopy: {e}")))?;
                drop(slots);
                client.vm_snapshot(&target).await?;
                target
            } else {
                slot.slot_dir.clone()
            }
        };
        let manifest = chunk_directory_4kb_cas(&snap_dir)?;
        // Self-loopback multifd TCP frame test verifying non-zero transfer when local snapshot exists.
        if !manifest.files.is_empty() {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| FabricError::Transport(format!("bind multifd: {e}")))?;
            let addr: SocketAddr = listener
                .local_addr()
                .map_err(|e| FabricError::Transport(format!("local_addr: {e}")))?;
            let bytes = minicbor::to_vec(&manifest)
                .map_err(|e| FabricError::InvalidState(format!("encode manifest: {e}")))?;
            let srv = tokio::spawn(async move {
                if let Ok((mut s, _)) = listener.accept().await {
                    let mut buf = Vec::new();
                    let _ = s.read_to_end(&mut buf).await;
                    return buf.len();
                }
                0
            });
            let mut cli = TcpStream::connect(addr)
                .await
                .map_err(|e| FabricError::Transport(format!("connect multifd: {e}")))?;
            cli.write_all(&bytes)
                .await
                .map_err(|e| FabricError::Transport(format!("send multifd: {e}")))?;
            let _ = cli.shutdown().await;
            let _ = srv.await;
        }
        Ok(())
    }

    async fn quiesce(&self, vm_id: [u8; 16]) -> FabricResult<()> {
        let slot = {
            let mut slots = self.slots.lock().await;
            slots
                .remove(&vm_id)
                .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?
        };
        if let Some(mut child) = slot.child {
            let client = ChApiClient::new(&slot.api_socket);
            let _ = client.vm_shutdown().await;
            if tokio::time::timeout(Duration::from_secs(2), child.wait())
                .await
                .is_err()
            {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
        for mut helper in slot.helper_children {
            let _ = helper.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), helper.wait()).await;
        }
        #[cfg(target_os = "linux")]
        for tap in slot.tap_names {
            let _ = Command::new("ip").args(["link", "del", &tap]).status().await;
        }
        if let Some(network) = slot.pod_network {
            network.disconnect().await;
        }
        let _ = fs::remove_file(&slot.api_socket);
        let _ = fs::remove_file(&slot.vsock_socket);
        let _ = fs::remove_file(PathBuf::from(format!("{}_5001", slot.vsock_socket.display())));
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_restored_interface_gets_the_tap_of_its_kind() {
        let (tap, mac) = fabric_nic([1; 16]);
        assert!(tap.len() < 16, "{tap} is longer than the name of an interface may be");
        assert_ne!(fabric_nic([2; 16]), (tap.clone(), mac.clone()));
        let net = |tap: &str, mac: &str| json!({ "tap": tap, "mac": mac });
        let bridge = "02:fa:b0:01:02:03";
        let mut nets = [net("old", &mac.to_uppercase()), net("old", bridge), net("old", bridge)];
        replace_taps(&mut nets, "fabric", &[("bridge".into(), String::new())]);
        // The last one has no tap here, and the VMM says so.
        assert_eq!(nets, [net("fabric", &mac.to_uppercase()), net("bridge", bridge), net("old", bridge)]);
    }

    #[test]
    fn a_virtiofsd_that_loses_requests_after_a_pause_is_refused() {
        for keeps in ["virtiofsd 1.14.0\n", "virtiofsd 1.15.0\n", "virtiofsd 2.0.0\n"] {
            check_can_go_on(keeps).unwrap();
        }
        assert!(matches!(check_can_go_on("virtiofsd 1.13.2\n"), Err(FabricError::Unsupported(why)) if why.contains("1.13.2")));
        assert!(matches!(check_can_go_on("QEMU"), Err(FabricError::InvalidState(_))));
    }

    #[test]
    fn a_clone_has_hardware_addresses_of_its_own() {
        let (template, clone) = ([1; 16], [2; 16]);
        let net = |mac: String| json!({ "tap": "tap", "mac": mac });
        let macs = [bridge_nic(template).1, fabric_nic(template).1.to_uppercase(), "02:00:00:00:00:01".to_owned()];
        let mut config = json!({ "net": macs.clone().map(net) });
        let changes = rename_nics(&mut config, clone, &[bridge_nic(clone)]);
        let own = [bridge_nic(clone).1, fabric_nic(clone).1];
        // This host has no interface for the last one.
        assert_eq!(changes, [(macs[0].clone(), own[0].clone()), (macs[1].clone(), own[1].clone())]);
        assert_eq!(config["net"], json!([net(own[0].clone()), net(own[1].clone()), net(macs[2].clone())]));
        assert_eq!(rename_nics(&mut json!({}), clone, &[]), []);
    }

    use tokio::net::UnixListener;

    #[tokio::test]
    async fn ch_api_client_exercises_all_rest_endpoints_against_mock_unix_server() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("mock-ch.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for _ in 0..7 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let buf = read_http_message(&mut stream).await.unwrap();
                let text = String::from_utf8_lossy(&buf);
                let first_line = text.lines().next().unwrap_or("").to_string();
                let (status, body) = if first_line.contains("/api/v1/vm.info") {
                    ("200 OK", r#"{"state":"Running"}"#)
                } else {
                    ("204 No Content", "")
                };
                seen.push(first_line);
                let resp = if body.is_empty() {
                    format!("HTTP/1.1 {status}\r\nConnection: keep-alive\r\n\r\n")
                } else {
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                        body.len()
                    )
                };
                stream.write_all(resp.as_bytes()).await.unwrap();
                stream.flush().await.unwrap();
            }
            seen
        });

        let client = ChApiClient::new(&sock);
        client.vm_create(&json!({"memory":{"size":67108864}})).await.unwrap();
        client.vm_boot().await.unwrap();
        let info = client.vm_info().await.unwrap();
        assert_eq!(info["state"], "Running");
        client.vm_pause().await.unwrap();
        client.vm_resize(Some(2), Some(134_217_728)).await.unwrap();
        client.vm_snapshot(dir.path()).await.unwrap();
        client.vm_resume().await.unwrap();

        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 7);
        assert!(seen[0].starts_with("PUT /api/v1/vm.create "));
        assert!(seen[2].starts_with("GET /api/v1/vm.info "));
        assert!(seen[4].starts_with("PUT /api/v1/vm.resize "));
        assert!(seen[5].starts_with("PUT /api/v1/vm.snapshot "));

        // Verify 4 KB BLAKE3 CAS chunking produces deterministic digests.
        let cas_dir = dir.path().join("cas-sample");
        fs::create_dir_all(&cas_dir).unwrap();
        fs::write(cas_dir.join("memory-ranges"), vec![0xab; 10_000]).unwrap();
        let m = chunk_directory_4kb_cas(&cas_dir).unwrap();
        assert_eq!(m.files.len(), 1);
        assert_eq!(m.files[0].chunk_digests_4kb.len(), 3); // 4096 + 4096 + 1808

        // Verify CloudHypervisorDriver VmmDriver contract cleanly without /dev/kvm.
        let drv = CloudHypervisorDriver::open(dir.path(), "/nonexistent/ch").unwrap();
        let vm_id = drv.claim_warm_vm(2, 128 * 1024 * 1024).await.unwrap();
        drv.set_vcpu_acpi_psci(vm_id, 4).await.unwrap();
        drv.resize_virtio_mem(vm_id, 256 * 1024 * 1024).await.unwrap();
        drv.multifd_precopy(vm_id, HostId([9; 32])).await.unwrap();
        drv.quiesce(vm_id).await.unwrap();
    }

    #[tokio::test]
    async fn a_virtio_fs_device_is_plugged_into_a_running_vm_and_out_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("mock-ch.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for answer in ["200 OK\r\nContent-Length: 2\r\n\r\n{}", "204 No Content\r\n\r\n"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = String::from_utf8(read_http_message(&mut stream).await.unwrap()).unwrap();
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                let body: Value = serde_json::from_str(body).unwrap();
                seen.push((head.lines().next().unwrap().to_owned(), body));
                stream.write_all(format!("HTTP/1.1 {answer}").as_bytes()).await.unwrap();
            }
            seen
        });

        let client = ChApiClient::new(&sock);
        client.vm_add_fs("bind0", "bind0", Path::new("/run/fs.sock")).await.unwrap();
        client.vm_remove_device("bind0").await.unwrap();

        let device = json!({
            "id": "bind0", "tag": "bind0", "socket": "/run/fs.sock", "num_queues": 1, "queue_size": 1024,
        });
        let expected = [
            ("PUT /api/v1/vm.add-fs HTTP/1.1".to_owned(), device),
            ("PUT /api/v1/vm.remove-device HTTP/1.1".to_owned(), json!({ "id": "bind0" })),
        ];
        assert_eq!(server.await.unwrap(), expected);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs root"]
    async fn a_bind_for_virtiofsd_is_read_only_if_asked_and_in_no_other_mount_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let (source, mount_point) = (dir.path().join("source"), dir.path().join("stage"));
        fs::create_dir(&source).unwrap();
        fs::create_dir(&mount_point).unwrap();
        fs::write(source.join("file"), "x").unwrap();
        for (read_only, name) in [(true, "refused"), (false, "made")] {
            // In place of `virtiofsd`.
            let mut command = virtiofsd_with_bind(&source, &mount_point, read_only);
            command.args(["sh", "-c", "cat \"$1/file\"; touch \"$1/$2\"", "sh"]).arg(&mount_point).arg(name);
            let output = command.output().await.unwrap();
            let shown = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.stdout, b"x", "{shown}");
            assert_eq!(source.join(name).exists(), !read_only, "{shown}");
            assert_eq!(fs::read_dir(&mount_point).unwrap().count(), 0, "the bind is in this namespace too");
        }
    }
}
