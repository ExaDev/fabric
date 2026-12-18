//! Guest PID 1 runtime: minimal pseudo-filesystem mounting, `oom_score_adj` protection,
//! `/run/fabric/pressure.sock` framed `minicbor` listener, and selftest poweroff.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use crate::{DaemonProtectionPolicy, PRESSURE_SOCKET_PATH, PressureMessage};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCmdlineFlags {
    pub cvm: bool,
    pub selftest_poweroff: bool,
    pub pressure_socket: PathBuf,
}

impl Default for KernelCmdlineFlags {
    fn default() -> Self {
        Self {
            cvm: false,
            selftest_poweroff: false,
            pressure_socket: PathBuf::from(PRESSURE_SOCKET_PATH),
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
        return format!("{sys}-{rel}-{mach}");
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
    let policy = DaemonProtectionPolicy::default();
    apply_oom_protection(&policy);

    #[cfg(unix)]
    let listener = match bind_pressure_listener(&flags.pressure_socket) {
        Ok(l) => Some(l),
        Err(_) => None,
    };

    let kernel = kernel_release_string();
    let banner = format!(
        "FABRIC_GUEST_INIT_READY pid={pid} arch={} kernel={kernel} cvm={} pressure_sock={}",
        std::env::consts::ARCH,
        flags.cvm,
        flags.pressure_socket.display()
    );
    println!("{banner}");
    let _ = io::stdout().flush();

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

#[cfg(test)]
mod tests {
    use super::*;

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
