//! Pure-Rust in-guest `seccomp_unotify` `/dev/*` trap supervisor and synthetic GPU metadata.

pub const DEVTRAP_SOCK_PATH: &str = "/run/fabric/devtrap.sock";
pub const DEVLEASE_STATS_PATH: &str = "/run/fabric/devlease-stats.json";

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct DevleaseStats {
    pub seccomp_unotify_active: bool,
    pub trapped_opens: u64,
    pub nvidia_opens: u64,
    pub metal_opens: u64,
    /// Calls of `io_uring_setup`, each of which pins its process to `node-bound` devices.
    pub io_uring_setups: u64,
    /// Opens of a device node by a process that is pinned to `node-bound` devices.
    pub node_bound_opens: u64,
    pub last_path: String,
    pub last_pid: u32,
}

#[cfg(target_os = "linux")]
mod linux_devtrap {
    use super::*;
    use fabric_linux_ffi::seccomp::{DevtrapEvent, TrapAnswer};
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;
    use std::sync::{Mutex, PoisonError};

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

    impl DevleaseStats {
        /// Count `event`, and refuse a pinned process a placeholder. That process opens files where the trap does not see it, so only the node of a device that is attached to this microVM will do for it.
        pub(super) fn record(&mut self, event: DevtrapEvent<'_>) -> TrapAnswer {
            let (tid, path, node_bound) = match event {
                DevtrapEvent::DeviceOpen { tid, path, node_bound } => (tid, path, node_bound),
                DevtrapEvent::IoUringSetup { .. } => {
                    self.io_uring_setups = self.io_uring_setups.saturating_add(1);
                    return TrapAnswer::Continue;
                }
            };
            self.trapped_opens = self.trapped_opens.saturating_add(1);
            if path.starts_with("/dev/nvidia") {
                self.nvidia_opens = self.nvidia_opens.saturating_add(1);
            } else if path.starts_with("/dev/fabric-metal") {
                self.metal_opens = self.metal_opens.saturating_add(1);
            }
            self.last_path = path.to_string();
            self.last_pid = tid;
            if !node_bound {
                return TrapAnswer::Continue;
            }
            self.node_bound_opens = self.node_bound_opens.saturating_add(1);
            if fs::metadata(path).is_ok_and(|node| node.file_type().is_char_device()) {
                TrapAnswer::Continue
            } else {
                TrapAnswer::Refuse(rustix::io::Errno::NODEV.raw_os_error())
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
        let stats = DevleaseStats { seccomp_unotify_active: true, ..Default::default() };
        write_stats(&stats);
        let stats = Mutex::new(stats);
        std::thread::spawn(move || {
            fabric_linux_ffi::seccomp::run_devtrap_supervisor(listener, move |event| {
                let mut stats = stats.lock().unwrap_or_else(PoisonError::into_inner);
                let answer = stats.record(event);
                write_stats(&stats);
                answer
            });
        });
    }

    pub fn run_devtrap_exec(args: &[String]) -> i32 {
        let [start_state, prog, tail @ ..] = args else {
            eprintln!("__devtrap-exec: expected <start_state> <prog> [args...]");
            return 2;
        };
        let _ = fabric_linux_ffi::seccomp::install_devtrap_and_send_fd(DEVTRAP_SOCK_PATH);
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use fabric_linux_ffi::seccomp::{DevtrapEvent, TrapAnswer};

    #[test]
    fn a_pinned_process_gets_a_device_and_never_a_placeholder() {
        let dir = tempfile::tempdir().unwrap();
        let placeholder = dir.path().join("nvidia0");
        std::fs::write(&placeholder, "").unwrap();
        let placeholder = placeholder.to_str().unwrap();
        let mut stats = DevleaseStats::default();
        let mut open = |path, node_bound| {
            stats.record(DevtrapEvent::DeviceOpen { tid: 7, path, node_bound })
        };
        let no_device = TrapAnswer::Refuse(rustix::io::Errno::NODEV.raw_os_error());
        assert_eq!(open(placeholder, false), TrapAnswer::Continue);
        assert_eq!(open(placeholder, true), no_device);
        assert_eq!(open("/dev/null", true), TrapAnswer::Continue);
        assert_eq!(stats.record(DevtrapEvent::IoUringSetup { pid: 7 }), TrapAnswer::Continue);
        assert_eq!((stats.trapped_opens, stats.node_bound_opens, stats.io_uring_setups), (3, 2, 1));
    }
}
