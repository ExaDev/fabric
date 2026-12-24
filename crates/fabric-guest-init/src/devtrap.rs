//! Pure-Rust in-guest `seccomp_unotify` `/dev/*` trap supervisor and synthetic GPU metadata.

pub const DEVTRAP_SOCK_PATH: &str = "/run/fabric/devtrap.sock";
pub const DEVLEASE_STATS_PATH: &str = "/run/fabric/devlease-stats.json";

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct DevleaseStats {
    pub seccomp_unotify_active: bool,
    pub trapped_opens: u64,
    pub nvidia_opens: u64,
    pub metal_opens: u64,
    pub last_path: String,
    pub last_pid: u32,
}

#[cfg(target_os = "linux")]
mod linux_devtrap {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;
    use std::sync::{Arc, Mutex};

    fn write_stats(st: &DevleaseStats) {
        let _ = fs::create_dir_all("/run/fabric");
        if let Ok(s) = serde_json::to_string_pretty(st) {
            let _ = fs::write(DEVLEASE_STATS_PATH, format!("{s}\n"));
        }
    }

    pub fn stage_device_placeholders() {
        for dev in [
            "/dev/nvidia0",
            "/dev/nvidiactl",
            "/dev/nvidia-uvm",
            "/dev/fabric-metal0",
        ] {
            let p = Path::new(dev);
            if !p.exists()
                && OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(p)
                    .is_ok()
            {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o666));
            }
        }
    }

    pub fn spawn_devtrap_supervisor() {
        stage_device_placeholders();
        let _ = fs::create_dir_all("/run/fabric");
        let _ = fs::remove_file(DEVTRAP_SOCK_PATH);
        let Ok(listener) = UnixListener::bind(DEVTRAP_SOCK_PATH) else {
            return;
        };
        let _ = fs::set_permissions(DEVTRAP_SOCK_PATH, fs::Permissions::from_mode(0o666));
        let stats = Arc::new(Mutex::new(DevleaseStats {
            seccomp_unotify_active: true,
            ..Default::default()
        }));
        if let Ok(g) = stats.lock() {
            write_stats(&g);
        }
        std::thread::spawn(move || {
            let st_cb = Arc::clone(&stats);
            fabric_linux_ffi::seccomp::run_devtrap_supervisor(listener, move |pid, path| {
                if let Ok(mut g) = st_cb.lock() {
                    g.seccomp_unotify_active = true;
                    g.trapped_opens = g.trapped_opens.saturating_add(1);
                    if path.starts_with("/dev/nvidia") {
                        g.nvidia_opens = g.nvidia_opens.saturating_add(1);
                    } else if path.starts_with("/dev/fabric-metal") {
                        g.metal_opens = g.metal_opens.saturating_add(1);
                    }
                    g.last_path = path.to_string();
                    g.last_pid = pid;
                    write_stats(&g);
                }
            });
        });
    }

    pub fn run_devtrap_exec(args: &[String]) -> i32 {
        let [start_state, prog, tail @ ..] = args else {
            eprintln!("__devtrap-exec: expected <start_state> <prog> [args...]");
            return 2;
        };
        let _ = fabric_linux_ffi::seccomp::install_openat_notify_and_send_fd(DEVTRAP_SOCK_PATH);
        let mut command = Command::new(prog);
        command.args(tail);
        if let Err(e) = crate::agent::apply_start_argument(&mut command, start_state) {
            eprintln!("__devtrap-exec {prog}: {e}");
            return 127;
        }
        let err = command.exec();
        eprintln!("__devtrap-exec exec {prog}: {err}");
        127
    }
}

/// Stage RAM `/dev/nvidia*` and `/dev/fabric-metal0` placeholders and start the `seccomp_unotify`
/// trap supervisor on Linux guests.
pub fn spawn_devtrap_supervisor() {
    #[cfg(target_os = "linux")]
    linux_devtrap::spawn_devtrap_supervisor();
}

/// Install `seccomp_unotify` and `exec` `<process> <prog> [args...]` (multi-call helper), where `<process>` is the process argument of the guest agent.
pub fn run_devtrap_exec(args: &[String]) -> i32 {
    #[cfg(target_os = "linux")]
    {
        linux_devtrap::run_devtrap_exec(args)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        127
    }
}
