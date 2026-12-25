//! Workspace bundle packing/hydration (with traversal validation) and local host capability
//! probing for `PeerMeta` advertisements and `FabricScheduler` placement.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

/// Single regular file inside a packed VM `/workspace` snapshot manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct WorkspaceFileEntry {
    #[n(0)]
    pub rel_path: String,
    #[n(1)]
    pub mode: u32,
    #[n(2)]
    pub digest: Digest32,
    #[n(3)]
    pub size_bytes: u64,
}

/// Content-addressed manifest capturing all regular files inside a VM `/workspace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct WorkspaceBundleManifest {
    #[n(0)]
    pub workspace_id: Option<String>,
    #[n(1)]
    pub root_digest: Digest32,
    #[n(2)]
    pub files: Vec<WorkspaceFileEntry>,
}

/// Cached local host capabilities advertised in `PeerMeta`.
#[derive(Debug, Clone)]
pub struct LocalHostCapabilities {
    pub runtimes: Vec<String>,
    pub gpus: Vec<String>,
    pub default_kernel: Option<String>,
    pub default_initrd: Option<String>,
    pub default_rootfs: Option<String>,
    pub cpu_cores: u32,
    pub mem_total_bytes: u64,
}

impl LocalHostCapabilities {
    pub fn probe() -> Self {
        Self {
            runtimes: probe_host_runtimes(),
            gpus: probe_host_gpus(),
            default_kernel: probe_default_kernel(),
            default_initrd: probe_default_initrd(),
            default_rootfs: probe_default_rootfs(),
            cpu_cores: probe_cpu_cores(),
            mem_total_bytes: probe_mem_total_bytes(),
        }
    }
}

/// Validate a relative workspace path, rejecting absolute paths, `..`, or backslash escapes.
pub fn validate_safe_rel_path(rel: &str) -> FabricResult<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return Err(FabricError::Denied(format!(
            "invalid workspace relative path '{rel}'"
        )));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(FabricError::Denied(format!(
            "absolute workspace path rejected: '{rel}'"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FabricError::Denied(format!(
                    "path traversal rejected in workspace path '{rel}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(FabricError::Denied(format!(
            "empty normalized workspace path '{rel}'"
        )));
    }
    Ok(clean)
}

/// Collect regular files under `root` deterministically (skipping symlinks and special files).
pub fn collect_workspace_files(root: &Path) -> FabricResult<Vec<(String, u32, Vec<u8>)>> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return Ok(out);
    }
    walk_regular_files(root, root, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn walk_regular_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, u32, Vec<u8>)>,
) -> FabricResult<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(e) => {
            return Err(FabricError::Transport(format!(
                "read workspace {}: {e}",
                dir.display()
            )));
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk_regular_files(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| FabricError::InvalidState(format!("strip_prefix: {e}")))?
                .to_string_lossy()
                .replace('\\', "/");
            let data = match fs::read(&path) {
                Ok(d) => d,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => continue,
                Err(e) => {
                    return Err(FabricError::Transport(format!(
                        "read {}: {e}",
                        path.display()
                    )));
                }
            };
            out.push((rel, permission_bits(&path), data));
        }
    }
    Ok(())
}

/// The permission bits of the file at `path` as a manifest carries them.
fn permission_bits(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o644)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0o644
    }
}

/// What a workspace directory holds, reduced to what decides whether it changed.
pub(crate) struct WorkspaceState {
    /// The permission bits, the size and the BLAKE3 digest of each regular file, by relative path.
    files: BTreeMap<String, (u32, u64, [u8; 32])>,
}

impl WorkspaceState {
    pub(crate) fn read(root: &Path) -> FabricResult<Self> {
        let files = collect_workspace_files(root)?
            .into_iter()
            .map(|(rel, mode, data)| {
                (rel, (mode, data.len() as u64, *blake3::hash(&data).as_bytes()))
            })
            .collect();
        Ok(Self { files })
    }

    /// Note that the file `rel` now holds `data`. It was written to `path`, which its permission bits are read from.
    pub(crate) fn record(&mut self, rel: &Path, path: &Path, data: &[u8]) {
        self.files.insert(
            rel.to_string_lossy().replace('\\', "/"),
            (permission_bits(path), data.len() as u64, *blake3::hash(data).as_bytes()),
        );
    }

    pub(crate) fn hash(&self) -> Digest32 {
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/local-ws-hash/v1");
        for (rel, (mode, size, digest)) in &self.files {
            h.update(&(rel.len() as u64).to_le_bytes());
            h.update(rel.as_bytes());
            h.update(&mode.to_le_bytes());
            h.update(&size.to_le_bytes());
            h.update(digest);
        }
        Digest32(*h.finalize().as_bytes())
    }
}

/// Compute a deterministic BLAKE3 root digest over sorted `WorkspaceFileEntry` items.
pub fn compute_workspace_root_digest(files: &[WorkspaceFileEntry]) -> Digest32 {
    let mut h = blake3::Hasher::new();
    h.update(b"fabric/workspace-manifest/v1");
    for f in files {
        h.update(&(f.rel_path.len() as u64).to_le_bytes());
        h.update(f.rel_path.as_bytes());
        h.update(&f.mode.to_le_bytes());
        h.update(&f.size_bytes.to_le_bytes());
        h.update(&f.digest.0);
    }
    Digest32(*h.finalize().as_bytes())
}

pub fn probe_host_runtimes() -> Vec<String> {
    if cfg!(target_os = "macos") {
        let mut rts = Vec::new();
        if cfg!(target_arch = "aarch64") {
            let major = std::process::Command::new("sw_vers")
                .args(["-productVersion"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .trim()
                        .split('.')
                        .next()
                        .and_then(|m| m.parse::<u32>().ok())
                })
                .unwrap_or(0);
            if major >= 15 {
                rts.push("core.vmm".to_string());
            }
        }
        rts.push("core.vz".to_string());
        rts.push("ext.apple/metal-objc2".to_string());
        rts
    } else {
        let mut rts = Vec::new();
        if cfg!(target_arch = "aarch64") && Path::new("/dev/kvm").exists() {
            rts.push("core.vmm".to_string());
        }
        rts.push("core.kvm".to_string());
        if Path::new("/dev/nvidia0").exists() {
            rts.push("ext.nvidia/cuda-rpc".to_string());
        }
        rts
    }
}

pub fn probe_host_gpus() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        if let Some(m) = devlease::probe_metal_device() {
            return vec![format!("{} (Metal)", m.name)];
        }
        let brand = std::process::Command::new("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());
        match brand {
            Some(b) => vec![format!("{b} (Metal)")],
            None => vec!["Apple Metal".to_string()],
        }
    }
    #[cfg(target_os = "linux")]
    {
        let inv = devlease::scan_linux_host_devices().unwrap_or_default();
        let has_nvidia = !inv.nvidia_nodes.is_empty()
            || inv.accelerators().iter().any(|d| d.is_nvidia());
        if has_nvidia {
            let names = std::process::Command::new("nvidia-smi")
                .args(["--query-gpu=name", "--format=csv,noheader"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if names.is_empty() {
                vec!["NVIDIA GPU".to_string()]
            } else {
                names
            }
        } else if inv.accelerators().iter().any(|d| d.is_amd()) {
            vec!["AMD ROCm GPU".to_string()]
        } else {
            Vec::new()
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Vec::new()
    }
}

pub fn probe_default_kernel() -> Option<String> {
    if let Ok(k) = std::env::var("FABRIC_DEFAULT_KERNEL") {
        if !k.is_empty() && Path::new(&k).is_file() {
            return Some(k);
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    for cand in ["Image", "vmlinuz"] {
        let p = home.join(".local/share/fabric").join(cand);
        if p.is_file() {
            return Some(p.display().to_string());
        }
    }
    None
}

pub fn probe_default_initrd() -> Option<String> {
    if let Ok(i) = std::env::var("FABRIC_DEFAULT_INITRD") {
        if !i.is_empty() && Path::new(&i).is_file() {
            return Some(i);
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let p = home.join(".local/share/fabric/initrd.cpio");
    p.is_file().then(|| p.display().to_string())
}

pub fn probe_default_rootfs() -> Option<String> {
    if let Ok(r) = std::env::var("FABRIC_DEFAULT_ROOTFS") {
        if !r.is_empty() && Path::new(&r).is_file() {
            return Some(r);
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let p = home.join(".local/share/fabric/rootfs.ext4");
    p.is_file().then(|| p.display().to_string())
}

pub fn probe_cpu_cores() -> u32 {
    std::thread::available_parallelism()
        .ok()
        .and_then(|n| u32::try_from(n.get()).ok())
        .unwrap_or(2)
}

pub fn probe_mem_total_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                if let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    return kb.saturating_mul(1024);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
    {
        if out.status.success() {
            if let Ok(bytes) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>() {
                return bytes;
            }
        }
    }
    8 << 30
}

/// Parse macOS `vm_stat` output and return reclaimable/available RAM in bytes
/// (`(Pages free + Pages inactive + Pages speculative + Pages purgeable) * page_size`).
pub fn parse_macos_vm_stat_available_bytes(vm_stat_output: &str) -> Option<u64> {
    let mut page_size: u64 = 16_384;
    let mut pages_free: u64 = 0;
    let mut pages_inactive: u64 = 0;
    let mut pages_spec: u64 = 0;
    let mut pages_purgeable: u64 = 0;
    let mut saw_any = false;
    for line in vm_stat_output.lines() {
        if let Some(rest) = line.split("page size of ").nth(1) {
            if let Some(num) = rest.split_whitespace().next() {
                if let Ok(ps) = num.parse::<u64>() {
                    if ps >= 4096 {
                        page_size = ps;
                    }
                }
            }
            continue;
        }
        let parse_val = |prefix: &str| -> Option<u64> {
            line.strip_prefix(prefix)
                .map(|r| r.trim().trim_end_matches('.'))
                .and_then(|s| s.parse::<u64>().ok())
        };
        if let Some(v) = parse_val("Pages free:") {
            pages_free = v;
            saw_any = true;
        } else if let Some(v) = parse_val("Pages inactive:") {
            pages_inactive = v;
            saw_any = true;
        } else if let Some(v) = parse_val("Pages speculative:") {
            pages_spec = v;
            saw_any = true;
        } else if let Some(v) = parse_val("Pages purgeable:") {
            pages_purgeable = v;
            saw_any = true;
        }
    }
    saw_any.then(|| {
        pages_free
            .saturating_add(pages_inactive)
            .saturating_add(pages_spec)
            .saturating_add(pages_purgeable)
            .saturating_mul(page_size)
    })
}

/// Probe currently available/free host RAM in bytes for PSI/headroom-aware scheduling.
pub fn probe_mem_free_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                if let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    return kb.saturating_mul(1024);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("vm_stat").output() {
        if out.status.success() {
            if let Some(bytes) =
                parse_macos_vm_stat_available_bytes(&String::from_utf8_lossy(&out.stdout))
            {
                return bytes;
            }
        }
    }
    probe_mem_total_bytes() / 2
}

/// Read `/proc/pressure/{cpu,memory}` `some avg10=` into basis points (`0..=10_000`).
pub fn probe_psi_some_avg10_bp(path: &str) -> u32 {
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("some ") {
                for tok in rest.split_whitespace() {
                    if let Some(val) = tok.strip_prefix("avg10=") {
                        if let Ok(f) = val.parse::<f64>() {
                            return (f.clamp(0.0, 100.0) * 100.0).round() as u32;
                        }
                    }
                }
            }
        }
    }
    0
}
