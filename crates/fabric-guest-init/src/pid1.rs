//! Guest PID 1 runtime: minimal pseudo-filesystem mounting, `oom_score_adj` protection,
//! `/run/fabric/pressure.sock` framed `minicbor` listener, and selftest poweroff.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use crate::{DaemonProtectionPolicy, PRESSURE_SOCKET_PATH, PressureMessage};
use fabric_schema::guest_rpc::{ACTIVE_VCPUS_FLAG, NETWORK_GIVEN};
use fabric_schema::runtime::{
    GUEST_RUN_EXIT_PREFIX, GUEST_RUN_STDERR_PREFIX, GUEST_RUN_STDOUT_PREFIX, GuestRunSpec,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCmdlineFlags {
    pub cvm: bool,
    pub selftest_poweroff: bool,
    pub pressure_socket: PathBuf,
    /// `fabric.run=<path>`: JSON `GuestRunSpec` to execute to completion, then power off.
    pub run_spec: Option<PathBuf>,
    /// `fabric.mode=daemon` or `--vsock-agent`: run persistent `AF_VSOCK` guest control agent.
    pub daemon_mode: bool,
    /// `fabric.workspace_tag=<tag>`: virtio-fs mount tag for `/workspace`.
    pub workspace_tag: String,
    /// `fabric.rootfs=<dev>`: persistent ext4 block device (e.g. `/dev/vda`) to pivot/chroot into.
    pub rootfs_dev: Option<String>,
    /// `fabric.epoch=<unix_secs>`: host UTC epoch seconds to initialize guest `CLOCK_REALTIME`.
    pub epoch_secs: Option<u64>,
    /// [`NETWORK_GIVEN`]: leave the interfaces alone until the host says what they are.
    pub network_given: bool,
    /// [`ACTIVE_VCPUS_FLAG`]: how many of the vCPUs everything in the guest uses.
    pub active_vcpus: Option<u32>,
}

impl Default for KernelCmdlineFlags {
    fn default() -> Self {
        Self {
            cvm: false,
            selftest_poweroff: false,
            pressure_socket: PathBuf::from(PRESSURE_SOCKET_PATH),
            run_spec: None,
            daemon_mode: false,
            workspace_tag: "workspace".to_string(),
            rootfs_dev: None,
            epoch_secs: None,
            network_given: false,
            active_vcpus: None,
        }
    }
}

/// Parse kernel cmdline + CLI flags cleanly.
pub fn parse_guest_flags(cmdline: &str, args: &[String]) -> KernelCmdlineFlags {
    let mut out = KernelCmdlineFlags::default();
    for tok in cmdline.split_whitespace() {
        if tok == "fabric.cvm=1" {
            out.cvm = true;
        } else if tok == "fabric.selftest=poweroff" {
            out.selftest_poweroff = true;
        } else if tok == NETWORK_GIVEN {
            out.network_given = true;
        } else if tok == "fabric.mode=daemon" {
            out.daemon_mode = true;
        } else if let Some(tag) = tok.strip_prefix("fabric.workspace_tag=") {
            if !tag.is_empty() {
                out.workspace_tag = tag.to_string();
            }
        } else if let Some(dev) = tok.strip_prefix("fabric.rootfs=") {
            if !dev.is_empty() {
                out.rootfs_dev = Some(dev.to_string());
            }
        } else if let Some(ep) = tok.strip_prefix("fabric.epoch=") {
            if let Ok(secs) = ep.parse::<u64>() {
                out.epoch_secs = Some(secs);
            }
        } else if let Some(count) = tok.strip_prefix(ACTIVE_VCPUS_FLAG) {
            out.active_vcpus = count.parse().ok();
        } else if let Some(path) = tok.strip_prefix("fabric.run=") {
            if !path.is_empty() {
                out.run_spec = Some(PathBuf::from(path));
            }
        } else if let Some(sock) = tok.strip_prefix("fabric.pressure_sock=") {
            if !sock.is_empty() {
                out.pressure_socket = PathBuf::from(sock);
            }
        }
    }
    for a in args {
        if a == "--cvm" {
            out.cvm = true;
        } else if a == "--poweroff-after-ready" {
            out.selftest_poweroff = true;
        } else if a == "--vsock-agent" {
            out.daemon_mode = true;
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn mount_early_filesystems() -> Vec<String> {
    use rustix::mount::{MountFlags, mount};

    let specs: [(&str, &str, &str, MountFlags); 6] = [
        ("proc", "/proc", "proc", MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC),
        ("sysfs", "/sys", "sysfs", MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC),
        ("devtmpfs", "/dev", "devtmpfs", MountFlags::NOSUID),
        ("devpts", "/dev/pts", "devpts", MountFlags::NOSUID | MountFlags::NOEXEC),
        ("tmpfs", "/run", "tmpfs", MountFlags::NOSUID | MountFlags::NODEV),
        ("tmpfs", "/tmp", "tmpfs", MountFlags::NOSUID | MountFlags::NODEV),
    ];

    let mut notes = Vec::new();
    for (src, target, fstype, flags) in specs {
        let _ = fs::create_dir_all(target);
        match mount(src, target, fstype, flags, None) {
            Ok(()) => notes.push(format!("mounted:{target}")),
            Err(e) => notes.push(format!("mount_skip:{target}:{e}")),
        }
    }
    notes
}

#[cfg(not(target_os = "linux"))]
fn mount_early_filesystems() -> Vec<String> {
    Vec::new()
}

fn kernel_release_string() -> String {
    #[cfg(target_os = "linux")]
    {
        let u = rustix::system::uname();
        let sys = u.sysname().to_string_lossy();
        let rel = u.release().to_string_lossy();
        let mach = u.machine().to_string_lossy();
        format!("{sys}-{rel}-{mach}")
    }
    #[cfg(not(target_os = "linux"))]
    {
        format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
    }
}

fn apply_oom_protection(policy: &DaemonProtectionPolicy) {
    let _ = fs::write("/proc/self/oom_score_adj", policy.oom_score_adj.to_string());
}

#[cfg(unix)]
fn bind_pressure_listener(sock_path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(sock_path);
    UnixListener::bind(sock_path)
}

#[cfg(unix)]
pub fn handle_pressure_stream(mut stream: UnixStream) -> io::Result<usize> {
    let mut seq = 0u64;
    let mut handled = 0usize;
    loop {
        let mut len_buf = [0u8; 4];
        match stream.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(handled),
            Err(e) => return Err(e),
        }
        let body_len = u32::from_be_bytes(len_buf) as usize;
        if body_len == 0 || body_len > 1_048_576 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid frame len"));
        }
        let mut body = vec![0u8; body_len];
        stream.read_exact(&mut body)?;
        let msg: PressureMessage = minicbor::decode(&body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        seq = seq.saturating_add(1);
        let reclaimed_bytes = match msg {
            PressureMessage::MemoryPressure {
                target_reclaim_bytes,
                ..
            } => target_reclaim_bytes,
            PressureMessage::ResourceYield { .. } | PressureMessage::Ack { .. } => 0,
        };
        let ack = PressureMessage::Ack {
            seq,
            reclaimed_bytes,
        };
        let encoded = minicbor::to_vec(&ack)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let out_len = u32::try_from(encoded.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ack len overflow"))?;
        stream.write_all(&out_len.to_be_bytes())?;
        stream.write_all(&encoded)?;
        stream.flush()?;
        handled = handled.saturating_add(1);
    }
}

/// Write a framed `PressureMessage` and decode its `PressureMessage::Ack` synchronously.
#[cfg(unix)]
pub fn send_pressure_message(sock_path: &Path, msg: &PressureMessage) -> io::Result<PressureMessage> {
    let mut stream = UnixStream::connect(sock_path)?;
    let encoded = minicbor::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let len_u32 = u32::try_from(encoded.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "msg len overflow"))?;
    stream.write_all(&len_u32.to_be_bytes())?;
    stream.write_all(&encoded)?;
    stream.flush()?;

    let mut ack_len_buf = [0u8; 4];
    stream.read_exact(&mut ack_len_buf)?;
    let ack_len = u32::from_be_bytes(ack_len_buf) as usize;
    let mut ack_buf = vec![0u8; ack_len];
    stream.read_exact(&mut ack_buf)?;
    minicbor::decode(&ack_buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

#[cfg(target_os = "linux")]
fn poweroff_if_pid1(is_pid1: bool) {
    if is_pid1 {
        let _ = rustix::system::reboot(rustix::system::RebootCommand::PowerOff);
    }
}

#[cfg(not(target_os = "linux"))]
fn poweroff_if_pid1(_is_pid1: bool) {}

fn emit_stream_line(prefix: &str, payload: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut line = String::with_capacity(prefix.len() + payload.len() * 2 + 1);
    line.push_str(prefix);
    for &b in payload {
        line.push(HEX[usize::from(b >> 4)] as char);
        line.push(HEX[usize::from(b & 0xf)] as char);
    }
    line.push('\n');
    // Whole-line writes under the stdout lock keep the two stream threads from interleaving.
    let mut out = io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    let _ = out.flush();
}

fn pump_stream<R: Read>(mut reader: R, prefix: &'static str) {
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => emit_stream_line(prefix, &buf[..n]),
        }
    }
}

/// Execute the [`GuestRunSpec`] at `spec_path`, mirroring its stdout and stderr onto the console as
/// hex lines, and return its exit status (`127` when the spec or the executable is unusable).
pub fn run_guest_command(spec_path: &Path) -> i32 {
    use std::process::{Command, Stdio};

    let spec: GuestRunSpec = match fs::read_to_string(spec_path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(s) => s,
        Err(e) => {
            emit_stream_line(GUEST_RUN_STDERR_PREFIX, format!("run spec: {e}\n").as_bytes());
            return 127;
        }
    };
    let Some((program, args)) = spec.argv.split_first() else {
        emit_stream_line(GUEST_RUN_STDERR_PREFIX, b"run spec: empty argv\n");
        return 127;
    };
    let mut child = match Command::new(program)
        .args(args)
        .env_clear()
        .envs(spec.env.iter().map(|(k, v)| (k, v)))
        .current_dir(&spec.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            emit_stream_line(GUEST_RUN_STDERR_PREFIX, format!("exec {program}: {e}\n").as_bytes());
            return 127;
        }
    };
    let out_thread = child
        .stdout
        .take()
        .map(|s| std::thread::spawn(move || pump_stream(s, GUEST_RUN_STDOUT_PREFIX)));
    let err_thread = child
        .stderr
        .take()
        .map(|s| std::thread::spawn(move || pump_stream(s, GUEST_RUN_STDERR_PREFIX)));
    let status = child.wait();
    for t in [out_thread, err_thread].into_iter().flatten() {
        let _ = t.join();
    }
    match status {
        Ok(st) => {
            use std::os::unix::process::ExitStatusExt;
            st.code().or_else(|| st.signal().map(|s| 128 + s)).unwrap_or(1)
        }
        Err(_) => 1,
    }
}

#[cfg(target_os = "linux")]
fn load_guest_modules_and_mount_workspace(workspace_tag: &str) -> bool {
    use rustix::mount::{MountFlags, mount};

    let modules = [
        "vsock.ko",
        "vmw_vsock_virtio_transport_common.ko",
        "vmw_vsock_virtio_transport.ko",
        "virtiofs.ko",
        "binfmt_misc.ko",
    ];
    for name in modules {
        let p = Path::new("/lib/modules").join(name);
        if p.is_file() {
            let _ = std::process::Command::new("/bin/busybox")
                .args(["insmod", &p.display().to_string()])
                .status();
        }
    }
    // Load nbd.ko *before* chroot while /bin/busybox and /lib/modules/nbd.ko remain visible.
    let nbd_ko = Path::new("/lib/modules/nbd.ko");
    if nbd_ko.is_file() {
        let _ = std::process::Command::new("/bin/busybox")
            .args(["insmod", &nbd_ko.display().to_string(), "nbds_max=4"])
            .status();
    }
    // Load any extra dependency modules placed in /lib/modules/extra/.
    if let Ok(entries) = fs::read_dir("/lib/modules/extra") {
        let mut extras: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ko"))
            .collect();
        extras.sort();
        for p in extras {
            let _ = std::process::Command::new("/bin/busybox")
                .args(["insmod", &p.display().to_string()])
                .status();
        }
    }

    let _ = fs::create_dir_all("/workspace");
    mount(
        workspace_tag,
        "/workspace",
        "virtiofs",
        MountFlags::empty(),
        None,
    )
    .is_ok()
}

#[cfg(not(target_os = "linux"))]
fn load_guest_modules_and_mount_workspace(_workspace_tag: &str) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn configure_workload_cgroup_memory_headroom() {
    let _ = fs::write("/sys/fs/cgroup/cgroup.subtree_control", "+memory");
    let _ = fs::write("/sys/fs/cgroup/cgroup.subtree_control", "+pids");
    let mem_total_kib = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|txt| {
            txt.lines().find_map(|line| {
                line.strip_prefix("MemTotal:")
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|num| num.parse::<u64>().ok())
            })
        })
        .unwrap_or(512 * 1024);
    let mem_total_bytes = mem_total_kib.saturating_mul(1024);
    let high_bytes = (mem_total_bytes.saturating_mul(75) / 100).max(128 * 1024 * 1024);
    let _ = fs::write(
        "/sys/fs/cgroup/fabric-workloads/memory.high",
        high_bytes.to_string(),
    );
}

#[cfg(target_os = "linux")]
fn use_vcpus(count: Option<u32>) {
    // The host holds the guest to the time of as many processors in any case.
    if let Some(Err(e)) = count.map(crate::active_vcpus::set_active_vcpus) {
        eprintln!("use only some of the vCPUs: {e}");
    }
}

#[cfg(target_os = "linux")]
fn switch_to_persistent_rootfs(dev: &str, workspace_mounted: bool, active_vcpus: Option<u32>) -> io::Result<()> {
    use rustix::mount::{MountFlags, mount, mount_bind};

    let dev_path = Path::new(dev);
    for _ in 0..60 {
        if dev_path.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !dev_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("persistent rootfs device {dev} did not appear"),
        ));
    }

    fs::create_dir_all("/sysroot")?;
    let mut last_err = None;
    let mut mounted = false;
    for _ in 0..20 {
        match mount(dev, "/sysroot", "ext4", MountFlags::empty(), None) {
            Ok(()) => {
                mounted = true;
                break;
            }
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    if !mounted {
        return Err(io::Error::other(format!(
            "mount ext4 {dev} on /sysroot failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".into())
        )));
    }

    for sub in [
        "proc",
        "sys",
        "dev",
        "dev/pts",
        "run",
        "tmp",
        "workspace",
        "usr/local/bin",
        "root",
        "etc",
    ] {
        let _ = fs::create_dir_all(Path::new("/sysroot").join(sub));
    }

    // Bind pseudo-filesystems and /workspace into /sysroot so chroot sees live kernel interfaces.
    for (src, dst) in [
        ("/proc", "/sysroot/proc"),
        ("/sys", "/sysroot/sys"),
        ("/dev", "/sysroot/dev"),
        ("/dev/pts", "/sysroot/dev/pts"),
        ("/run", "/sysroot/run"),
        ("/tmp", "/sysroot/tmp"),
    ] {
        mount_bind(src, dst).map_err(|e| io::Error::other(format!("bind {src} -> {dst}: {e}")))?;
    }
    if workspace_mounted {
        mount_bind("/workspace", "/sysroot/workspace")
            .map_err(|e| io::Error::other(format!("bind /workspace: {e}")))?;
    }

    // Bind-mount in-RAM resolv.conf over /sysroot/etc/resolv.conf without touching the ext4 disk.
    let ram_resolv = Path::new(crate::seams::FABRIC_RESOLV_CONF_PATH);
    let target_resolv = Path::new("/sysroot/etc/resolv.conf");
    if ram_resolv.is_file() && target_resolv.exists() {
        let _ = mount_bind(ram_resolv, target_resolv);
    }

    rustix::process::chroot("/sysroot").map_err(|e| io::Error::other(format!("chroot: {e}")))?;
    std::env::set_current_dir(if workspace_mounted { "/workspace" } else { "/" })?;

    println!("FABRIC_GUEST_ROOTFS_MOUNTED dev={dev} workspace_mounted={workspace_mounted}");
    let _ = io::stdout().flush();

    // Mount cgroup2, bpffs, and securityfs *after* chroot so non-recursive /sys bind doesn't hide them.
    for (src, dst, fstype) in [
        ("cgroup2", "/sys/fs/cgroup", "cgroup2"),
        ("bpf", "/sys/fs/bpf", "bpf"),
        ("securityfs", "/sys/kernel/security", "securityfs"),
    ] {
        let _ = fs::create_dir_all(dst);
        let _ = mount(src, dst, fstype, MountFlags::empty(), None);
    }
    let _ = fs::create_dir_all("/sys/fs/cgroup/fabric-workloads");
    configure_workload_cgroup_memory_headroom();
    use_vcpus(active_vcpus);

    // Launch stock openssh-server using a RAM-only sshd_config that enables fail-open LD_PRELOAD
    // depth-1 offloading without touching /etc/ssh/sshd_config on the persistent rootfs disk.
    if Path::new("/usr/sbin/sshd").is_file() {
        let _ = fs::create_dir_all("/run/sshd");
        let sshd_cfg = Path::new("/run/fabric/sshd_config");
        let preload_line = if Path::new("/run/fabric/lib/libfabric_remexec_preload.so").is_file() {
            "SetEnv PATH=/run/fabric/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LD_LIBRARY_PATH=/run/fabric/lib LD_PRELOAD=/run/fabric/lib/libfabric_remexec_preload.so"
        } else {
            "SetEnv PATH=/run/fabric/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LD_LIBRARY_PATH=/run/fabric/lib"
        };
        let telemetry = crate::otlp::endpoint_variable()
            .map(|(name, value)| format!(" {name}={value}"))
            .unwrap_or_default();
        let cfg_body = format!(
            "Include /etc/ssh/sshd_config\nPermitRootLogin prohibit-password\nPubkeyAuthentication yes\nPasswordAuthentication no\nUsePAM no\n{preload_line}{telemetry}\n"
        );
        let args: &[&str] = if fs::write(sshd_cfg, cfg_body).is_ok() {
            &["-D", "-e", "-f", "/run/fabric/sshd_config"]
        } else {
            &["-D", "-e"]
        };
        let sshd_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        std::thread::spawn(move || loop {
            if let Ok(mut child) = std::process::Command::new("/usr/sbin/sshd")
                .args(&sshd_args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                let _ = fs::write(
                    format!("/proc/{}/oom_score_adj", child.id()),
                    "-500",
                );
                let _ = child.wait();
            }
            std::thread::sleep(Duration::from_millis(500));
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn switch_to_persistent_rootfs(dev: &str, _workspace_mounted: bool, _active_vcpus: Option<u32>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("persistent ext4 rootfs ({dev}) requires Linux"),
    ))
}

#[cfg(target_os = "linux")]
fn stage_in_ram_fabric_seams() {
    use rustix::mount::{MountFlags, mount};
    use std::os::unix::fs::PermissionsExt;

    let _ = fs::create_dir_all("/sys/fs/cgroup");
    let _ = mount("cgroup2", "/sys/fs/cgroup", "cgroup2", MountFlags::empty(), None);

    let _ = fs::create_dir_all(crate::seams::FABRIC_BIN_DIR);
    let _ = fs::create_dir_all(crate::seams::FABRIC_LIB_DIR);
    let _ = fs::create_dir_all(crate::seams::FABRIC_GPU_SYSFS_DIR);

    let init_path = Path::new("/init");
    let stub_path = Path::new(crate::seams::FABRIC_STUB_EXEC_PATH);
    if init_path.is_file() && fs::copy(init_path, stub_path).is_ok() {
        let _ = fs::set_permissions(stub_path, fs::Permissions::from_mode(0o755));
    }
    if let Err(e) = fs::copy("/bin/busybox", crate::seams::FABRIC_BUSYBOX_PATH) {
        eprintln!("stage busybox: {e}");
    }
    for tool in ["fabric-offload", "fabric-ctl", "fabric-gpu", "fabric-pool", "nvidia-smi", "stub-exec"] {
        let link_path = Path::new(crate::seams::FABRIC_BIN_DIR).join(tool);
        let _ = fs::remove_file(&link_path);
        let _ = std::os::unix::fs::symlink(stub_path, &link_path);
    }

    let shim_src = Path::new("/lib/fabric/libcuda.so.1");
    let shim_dst = Path::new(crate::seams::FABRIC_LIB_DIR).join("libcuda.so.1");
    if shim_src.is_file() && fs::copy(shim_src, &shim_dst).is_ok() {
        let _ = fs::set_permissions(&shim_dst, fs::Permissions::from_mode(0o755));
        for alias in ["libcudart.so", "libcudart.so.12"] {
            let alias_path = Path::new(crate::seams::FABRIC_LIB_DIR).join(alias);
            let _ = fs::remove_file(&alias_path);
            let _ = std::os::unix::fs::symlink("libcuda.so.1", &alias_path);
        }
    }

    let preload_src = Path::new("/lib/fabric/libfabric_remexec_preload.so");
    let preload_dst = Path::new(crate::seams::FABRIC_LIB_DIR).join("libfabric_remexec_preload.so");
    if preload_src.is_file() && fs::copy(preload_src, &preload_dst).is_ok() {
        let _ = fs::set_permissions(&preload_dst, fs::Permissions::from_mode(0o755));
    }

    let handoff_src = Path::new("/lib/fabric/fabric-stub-exec");
    let handoff_dst = Path::new(crate::intercept::HANDOFF_STUB_PATH);
    if handoff_src.is_file() && fs::copy(handoff_src, handoff_dst).is_ok() {
        let _ = fs::set_permissions(handoff_dst, fs::Permissions::from_mode(0o755));
    }

    for object in [crate::loopback::PROGRAMS_OBJECT, crate::loopback::UNIX_CONNECT_OBJECT] {
        let bundled = Path::new(crate::loopback::BUNDLED_LIB_DIR).join(object);
        // A bundle may be built without the BPF programs, which the loopback bridge then reports.
        if bundled.is_file() {
            let staged = Path::new(crate::seams::FABRIC_LIB_DIR).join(object);
            if let Err(error) = fs::copy(&bundled, &staged) {
                eprintln!("staging {}: {error}", bundled.display());
            }
        }
    }

    let nbd_src = Path::new("/lib/modules/nbd.ko");
    let nbd_dst = Path::new(crate::seams::FABRIC_LIB_DIR).join("nbd.ko");
    if nbd_src.is_file() {
        let _ = fs::copy(nbd_src, &nbd_dst);
    }

    let vmem_src = Path::new("/lib/modules/virtio_mem.ko");
    if vmem_src.is_file() {
        let vmem_dst = Path::new(crate::seams::FABRIC_LIB_DIR).join("virtio_mem.ko");
        let _ = fs::copy(vmem_src, &vmem_dst);
        let _ = std::process::Command::new("/bin/busybox")
            .args(["insmod", "/run/fabric/lib/virtio_mem.ko"])
            .status();
    }
    let auto_online = Path::new("/sys/devices/system/memory/auto_online_blocks");
    if auto_online.exists() && fs::write(auto_online, "online_movable\n").is_err() {
        let _ = fs::write(auto_online, "online\n");
    }

    let _ = fs::write(
        crate::seams::FABRIC_RESOLV_CONF_PATH,
        "nameserver 127.0.0.53\noptions edns0\n",
    );
    let _ = fs::create_dir_all("/etc");
    let _ = fs::write("/etc/resolv.conf", "nameserver 127.0.0.53\noptions edns0\n");
}

/// Ask for an address on the interface that is not that of the fabric, if there is one. What it had goes. It is no error when nobody offers an address.
///
/// # Errors
///
/// The programs for it cannot be started.
#[cfg(target_os = "linux")]
pub(crate) fn configure_guest_virtio_net() -> io::Result<()> {
    // Nothing answers DHCP on the interface of the fabric, whose address comes from the host.
    let has_dhcp = |name| matches!(crate::fabric_net::is_fabric_nic(name), Ok(false));
    if has_dhcp("eth0") {
        // Both were staged before the root file system of the guest took the place of the initramfs.
        let busybox = crate::seams::FABRIC_BUSYBOX_PATH;
        std::process::Command::new(busybox).args(["ifconfig", "eth0", "up"]).status()?;
        let handler = crate::seams::FABRIC_STUB_EXEC_PATH;
        fs::metadata(handler)?;
        std::process::Command::new(busybox)
            .args(["udhcpc", "-f", "-q", "-n", "-t", "6", "-T", "1", "-i", "eth0", "-s", handler])
            .status()?;
    }
    Ok(())
}

/// Run the guest init lifecycle: early mounts when PID 1, `pressure.sock` listener, readiness banner.
pub fn run_guest_init(args: &[String]) -> io::Result<()> {
    let pid = std::process::id();
    let is_pid1 = pid == 1;
    let force_pid1 = args.iter().any(|a| a == "--pid1");

    if is_pid1 || force_pid1 {
        let _ = mount_early_filesystems();
    }

    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let flags = parse_guest_flags(&cmdline, args);
    #[cfg(target_os = "linux")]
    if is_pid1 {
        if let Some(secs) = flags.epoch_secs {
            let ts = rustix::time::Timespec {
                tv_sec: i64::try_from(secs).unwrap_or(i64::MAX),
                tv_nsec: 0,
            };
            let _ = rustix::time::clock_settime(rustix::time::ClockId::Realtime, ts);
        }
    }
    let policy = DaemonProtectionPolicy::default();
    apply_oom_protection(&policy);

    let workspace_mounted = if flags.daemon_mode && (is_pid1 || force_pid1) {
        let ws = load_guest_modules_and_mount_workspace(&flags.workspace_tag);
        #[cfg(target_os = "linux")]
        {
            stage_in_ram_fabric_seams();
            if let Err(e) = crate::network::bring_up_loopback() {
                eprintln!("loopback interface: {e}");
            }
            if !flags.network_given {
                if let Err(e) = configure_guest_virtio_net() {
                    eprintln!("ask for an address: {e}");
                }
            }
        }
        ws
    } else {
        false
    };

    if flags.daemon_mode && (is_pid1 || force_pid1) {
        // Before sshd starts, which hands the OTLP endpoint to its sessions. The host must not read the telemetry or the requests of a confidential guest.
        if !flags.cvm {
            crate::otlp::start_in_guest();
            crate::egress::start_in_guest();
        }
        if let Some(ref dev) = flags.rootfs_dev {
            switch_to_persistent_rootfs(dev, workspace_mounted, flags.active_vcpus)?;
        }
        #[cfg(target_os = "linux")]
        {
            // Ensure cgroup2/bpffs/securityfs are mounted even when booting without rootfs_dev.
            if flags.rootfs_dev.is_none() {
                use rustix::mount::{MountFlags, mount};
                for (src, dst, fstype) in [
                    ("cgroup2", "/sys/fs/cgroup", "cgroup2"),
                    ("bpf", "/sys/fs/bpf", "bpf"),
                    ("securityfs", "/sys/kernel/security", "securityfs"),
                ] {
                    let _ = fs::create_dir_all(dst);
                    let _ = mount(src, dst, fstype, MountFlags::empty(), None);
                }
                let _ = fs::create_dir_all("/sys/fs/cgroup/fabric-workloads");
                configure_workload_cgroup_memory_headroom();
                use_vcpus(flags.active_vcpus);
            }
            // A command with a mount namespace of its own takes the later mounts of the guest, such as binds, only from a shared one.
            use rustix::mount::{MountPropagationFlags, mount_change};
            let shared = MountPropagationFlags::SHARED | MountPropagationFlags::REC;
            if let Err(e) = mount_change("/", shared) {
                eprintln!("share later mounts: {e}");
            }
            let controller = Arc::new(crate::remexec_ctl::Controller::from_env());
            let hooked = crate::intercept::register_programs().and_then(|hooked| {
                if hooked {
                    let socket = Path::new(crate::intercept::HANDOFF_SOCKET_PATH);
                    crate::exec_agent::spawn_exec_agent(socket, Arc::clone(&controller))?;
                }
                Ok(hooked)
            });
            match hooked {
                Ok(true) => println!("FABRIC_GUEST_EXEC_HOOK ready"),
                Ok(false) => {}
                Err(e) => eprintln!("exec hook: {e}"),
            }
            crate::seams::register_foreign_binfmt_misc();
            crate::seams::spawn_guest_dns_proxy();
            crate::remexec_ctl::spawn_remexec_listener(Arc::clone(&controller));
            crate::seams::spawn_cluster_headroom_poller(controller);
            crate::swap::spawn_remote_swap();
            crate::loopback::spawn_loopback_mesh_thread();
            crate::devtrap::spawn_devtrap_supervisor();
            crate::seams::spawn_gpu_sysfs_discovery();
        }
    }

    #[cfg(unix)]
    let listener = bind_pressure_listener(&flags.pressure_socket).ok();

    let kernel = kernel_release_string();
    let banner = format!(
        "FABRIC_GUEST_INIT_READY pid={pid} arch={} kernel={kernel} cvm={} pressure_sock={}",
        std::env::consts::ARCH,
        flags.cvm,
        flags.pressure_socket.display()
    );
    println!("{banner}");
    let _ = io::stdout().flush();

    if let Some(spec_path) = &flags.run_spec {
        let code = run_guest_command(spec_path);
        println!("{GUEST_RUN_EXIT_PREFIX}{code}");
        let _ = io::stdout().flush();
        std::thread::sleep(Duration::from_millis(50));
        poweroff_if_pid1(is_pid1);
        return Ok(());
    }

    if flags.daemon_mode {
        #[cfg(unix)]
        if let Some(pressure_listener) = listener {
            std::thread::spawn(move || {
                for conn in pressure_listener.incoming() {
                    if let Ok(stream) = conn {
                        let _ = handle_pressure_stream(stream);
                    } else {
                        break;
                    }
                }
            });
        }
        return run_vsock_daemon_loop(is_pid1, workspace_mounted, &kernel);
    }

    if flags.selftest_poweroff {
        std::thread::sleep(Duration::from_millis(50));
        #[cfg(unix)]
        if listener.is_some() {
            let _ = fs::remove_file(&flags.pressure_socket);
        }
        poweroff_if_pid1(is_pid1);
        return Ok(());
    }

    #[cfg(unix)]
    if let Some(listener) = listener {
        for conn in listener.incoming() {
            match conn {
                Ok(stream) => {
                    let _ = handle_pressure_stream(stream);
                }
                Err(_) => break,
            }
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn run_vsock_daemon_loop(is_pid1: bool, workspace_mounted: bool, kernel: &str) -> io::Result<()> {
    use fabric_schema::guest_rpc::GUEST_AGENT_VSOCK_PORT;

    let mut bound = None;
    let mut last_err = None;
    for _ in 0..40 {
        match vsock::VsockListener::bind_with_cid_port(
            vsock::VMADDR_CID_ANY,
            GUEST_AGENT_VSOCK_PORT,
        ) {
            Ok(l) => {
                bound = Some(l);
                break;
            }
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    let Some(listener) = bound else {
        return Err(last_err.unwrap_or_else(|| {
            io::Error::other("failed to bind AF_VSOCK listener")
        }));
    };

    println!(
        "FABRIC_GUEST_AGENT_READY pid={} vsock_port={GUEST_AGENT_VSOCK_PORT} workspace_mounted={workspace_mounted}",
        std::process::id()
    );
    let _ = io::stdout().flush();

    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel::<()>();
    let _ = listener.set_nonblocking(true);
    loop {
        if shutdown_rx.try_recv().is_ok() {
            if is_pid1 {
                rustix::fs::sync();
                let _ = rustix::mount::mount_remount("/", rustix::mount::MountFlags::RDONLY, "");
                rustix::fs::sync();
                std::thread::sleep(Duration::from_millis(50));
            }
            poweroff_if_pid1(is_pid1);
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                let _ = stream.set_nonblocking(false);
                let tx = shutdown_tx.clone();
                let k = kernel.to_string();
                std::thread::spawn(move || {
                    let served = crate::agent::serve_guest_agent_stream(
                        stream,
                        workspace_mounted,
                        &k,
                        Some(tx),
                    );
                    // The host only sees that the connection ends.
                    if let Err(e) = served {
                        eprintln!("the connection of {peer} to the agent failed: {e}");
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                eprintln!("accept a connection to the agent: {e}");
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run_vsock_daemon_loop(_is_pid1: bool, _workspace_mounted: bool, _kernel: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AF_VSOCK guest daemon requires Linux",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leasefail_event_returns_zero() {
        assert_eq!(crate::seams::handle_udhcpc_event("leasefail"), 0);
    }

    #[test]
    fn parse_flags_rootfs_dev() {
        let flags = parse_guest_flags(
            "console=hvc0 quiet fabric.mode=daemon fabric.rootfs=/dev/vda fabric.workspace_tag=ws",
            &[],
        );
        assert!(flags.daemon_mode);
        assert_eq!(flags.rootfs_dev.as_deref(), Some("/dev/vda"));
        assert_eq!(flags.workspace_tag, "ws");
        assert_eq!(parse_guest_flags("quiet", &[]).rootfs_dev, None);
    }

    #[test]
    fn a_guest_configures_its_interfaces_unless_it_is_given_its_network() {
        assert!(!parse_guest_flags("quiet", &[]).network_given);
        assert!(parse_guest_flags(&format!("quiet {NETWORK_GIVEN}"), &[]).network_given);
        assert_eq!(parse_guest_flags("quiet", &[]).active_vcpus, None);
        assert_eq!(parse_guest_flags(&format!("{ACTIVE_VCPUS_FLAG}3 quiet"), &[]).active_vcpus, Some(3));
    }

    #[test]
    fn run_flag_selects_spec_path_and_command_exit_status_is_returned() {
        let flags = parse_guest_flags("console=hvc0 fabric.run=/fabric/run.json quiet", &[]);
        assert_eq!(flags.run_spec, Some(PathBuf::from("/fabric/run.json")));
        assert_eq!(parse_guest_flags("quiet", &[]).run_spec, None);

        let dir = tempfile::tempdir().unwrap();
        let spec_path = dir.path().join("run.json");
        let write = |argv: &[&str]| {
            let spec = GuestRunSpec {
                argv: argv.iter().map(|s| (*s).to_string()).collect(),
                env: vec![("PATH".into(), "/usr/bin:/bin".into())],
                cwd: "/".into(),
            };
            fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
        };
        write(&["/bin/sh", "-c", "echo out; echo err >&2; exit 3"]);
        assert_eq!(run_guest_command(&spec_path), 3);
        write(&["/bin/sh", "-c", "kill -9 $$"]);
        assert_eq!(run_guest_command(&spec_path), 137);
        write(&["/nonexistent/binary"]);
        assert_eq!(run_guest_command(&spec_path), 127);
        write(&[]);
        assert_eq!(run_guest_command(&spec_path), 127);
        assert_eq!(run_guest_command(&dir.path().join("missing.json")), 127);
    }

    #[test]
    fn parse_flags_and_pressure_socket_round_trip() {
        let flags = parse_guest_flags(
            "console=ttyAMA0 quiet fabric.cvm=1 fabric.selftest=poweroff fabric.pressure_sock=/tmp/p.sock",
            &[],
        );
        assert!(flags.cvm);
        assert!(flags.selftest_poweroff);
        assert_eq!(flags.pressure_socket, PathBuf::from("/tmp/p.sock"));

        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("pressure.sock");
            let listener = bind_pressure_listener(&sock).unwrap();
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                handle_pressure_stream(stream).unwrap()
            });
            let ack = send_pressure_message(
                &sock,
                &PressureMessage::MemoryPressure {
                    target_reclaim_bytes: 4096,
                    psi_some_avg10_millis: 15,
                },
            )
            .unwrap();
            assert_eq!(
                ack,
                PressureMessage::Ack {
                    seq: 1,
                    reclaimed_bytes: 4096
                }
            );
            assert_eq!(server.join().unwrap(), 1);
        }
    }
}
