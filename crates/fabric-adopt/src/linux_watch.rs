//! Pure-Rust `#![forbid(unsafe_code)]` Linux kernel `inotify`, `/proc/self/status` `fanotify`
//! capability probe, and `sysfs` battery/thermal preemption telemetry.

use std::path::Path;

use fabric_traits::PreemptReason;
use serde::{Deserialize, Serialize};

/// Snapshot of Linux `/sys/class/power_supply`, `/sys/class/thermal`, and `fanotify` readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxPowerThermalSnapshot {
    pub is_linux: bool,
    pub on_battery: bool,
    pub min_battery_percent: Option<u8>,
    pub max_thermal_millic: Option<i64>,
    pub fanotify_capable: bool,
    pub preempt_reason: Option<PreemptReason>,
}

/// Probe Linux `/sys/class/power_supply`, `/sys/class/thermal`, and effective `CAP_SYS_ADMIN`.
#[cfg(target_os = "linux")]
#[must_use]
pub fn probe_linux_sysfs_power_thermal() -> LinuxPowerThermalSnapshot {
    use std::fs;

    let mut on_battery = false;
    let mut min_battery_percent: Option<u8> = None;

    if let Ok(entries) = fs::read_dir("/sys/class/power_supply") {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(status) = fs::read_to_string(p.join("status")) {
                if status.trim().eq_ignore_ascii_case("Discharging") {
                    on_battery = true;
                }
            }
            if let Ok(cap) = fs::read_to_string(p.join("capacity")) {
                if let Ok(pct) = cap.trim().parse::<u8>() {
                    min_battery_percent = Some(
                        min_battery_percent.map_or(pct, |cur| cur.min(pct)),
                    );
                }
            }
        }
    }

    let mut max_thermal_millic: Option<i64> = None;
    if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
        for entry in entries.flatten() {
            let p = entry.path();
            let is_zone = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("thermal_zone"));
            if !is_zone {
                continue;
            }
            if let Ok(temp) = fs::read_to_string(p.join("temp")) {
                if let Ok(mc) = temp.trim().parse::<i64>() {
                    max_thermal_millic = Some(max_thermal_millic.map_or(mc, |cur| cur.max(mc)));
                }
            }
        }
    }

    let fanotify_capable = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("CapEff:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        })
        .is_some_and(|cap_eff| (cap_eff & (1u64 << 21)) != 0);

    let preempt_reason = if max_thermal_millic.is_some_and(|t| t >= 85_000)
        || (on_battery && min_battery_percent.is_some_and(|pct| pct <= 20))
    {
        Some(PreemptReason::BatteryOrThermalBudget)
    } else {
        None
    };

    LinuxPowerThermalSnapshot {
        is_linux: true,
        on_battery,
        min_battery_percent,
        max_thermal_millic,
        fanotify_capable,
        preempt_reason,
    }
}

/// Non-Linux hosts return `is_linux = false` cleanly.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn probe_linux_sysfs_power_thermal() -> LinuxPowerThermalSnapshot {
    LinuxPowerThermalSnapshot {
        is_linux: false,
        on_battery: false,
        min_battery_percent: None,
        max_thermal_millic: None,
        fanotify_capable: false,
        preempt_reason: None,
    }
}

/// Recursive non-blocking `rustix::fs::inotify` directory watcher (`#![forbid(unsafe_code)]`).
#[derive(Debug)]
pub struct LinuxInotifyWatcher {
    #[cfg(target_os = "linux")]
    inner: std::sync::Mutex<linux_impl::InotifyInner>,
    #[cfg(not(target_os = "linux"))]
    _phantom: (),
}

impl LinuxInotifyWatcher {
    /// Start watching `root` recursively for filesystem modifications.
    pub fn start(root: &Path) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            let inner = linux_impl::InotifyInner::start(root)?;
            Ok(Self {
                inner: std::sync::Mutex::new(inner),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = root;
            Ok(Self { _phantom: () })
        }
    }

    /// Drain all pending kernel `inotify` events without blocking.
    #[must_use]
    pub fn drain_mutated_paths(&self) -> Vec<String> {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .lock()
                .map_or_else(|_| Vec::new(), |mut g| g.drain_mutated_paths())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::collections::BTreeMap;
    use std::fs;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::{Path, PathBuf};

    use rustix::fs::inotify::{CreateFlags, Reader, WatchFlags, add_watch, init};
    use rustix::io::Errno;

    #[derive(Debug)]
    pub(super) struct InotifyInner {
        fd: OwnedFd,
        base_dir: PathBuf,
        single_file_filter: Option<String>,
        wd_to_rel: BTreeMap<i32, PathBuf>,
    }

    impl InotifyInner {
        pub(super) fn start(root: &Path) -> Result<Self, String> {
            let fd = init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)
                .map_err(|e| format!("inotify_init1: {e}"))?;
            let (base_dir, single_file_filter) = if root.is_file() {
                let parent = root.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
                let name = root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(ToOwned::to_owned);
                (parent, name)
            } else {
                (root.to_path_buf(), None)
            };

            let mut inner = Self {
                fd,
                base_dir: base_dir.clone(),
                single_file_filter,
                wd_to_rel: BTreeMap::new(),
            };
            inner.watch_recursive(&base_dir, Path::new(""))?;
            Ok(inner)
        }

        fn watch_recursive(&mut self, dir: &Path, rel: &Path) -> Result<(), String> {
            let flags = WatchFlags::MODIFY
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::MOVED_FROM
                | WatchFlags::MOVED_TO
                | WatchFlags::CREATE
                | WatchFlags::DELETE;
            let wd = add_watch(&self.fd, dir, flags)
                .map_err(|e| format!("inotify_add_watch '{}': {e}", dir.display()))?;
            self.wd_to_rel.insert(wd, rel.to_path_buf());

            if self.single_file_filter.is_none() {
                if let Ok(entries) = fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        let child = entry.path();
                        if child.is_dir() {
                            if let Some(name) = child.file_name() {
                                let child_rel = rel.join(name);
                                self.watch_recursive(&child, &child_rel)?;
                            }
                        }
                    }
                }
            }
            Ok(())
        }

        pub(super) fn drain_mutated_paths(&mut self) -> Vec<String> {
            let mut buf = [MaybeUninit::uninit(); 4096];
            let mut out = Vec::new();
            let mut new_dirs = Vec::new();

            {
                let mut reader = Reader::new(self.fd.as_fd(), &mut buf);
                loop {
                    match reader.next() {
                        Err(Errno::AGAIN) => break,
                        Err(_) => break,
                        Ok(ev) => {
                            let Some(rel_dir) = self.wd_to_rel.get(&ev.wd()) else {
                                continue;
                            };
                            let Some(cname) = ev.file_name() else {
                                continue;
                            };
                            let fname = cname.to_string_lossy();
                            if let Some(ref only_name) = self.single_file_filter {
                                if fname.as_ref() != only_name {
                                    continue;
                                }
                            }
                            let rel_path = if rel_dir.as_os_str().is_empty() {
                                PathBuf::from(fname.as_ref())
                            } else {
                                rel_dir.join(fname.as_ref())
                            };
                            let disk_path = self.base_dir.join(&rel_path);
                            if disk_path.is_dir() && self.single_file_filter.is_none() {
                                new_dirs.push((disk_path, rel_path.clone()));
                            }
                            let rel_str = rel_path.to_string_lossy().to_string();
                            if !out.contains(&rel_str) {
                                out.push(rel_str);
                            }
                        }
                    }
                }
            }

            for (disk_dir, rel_dir) in new_dirs {
                let _ = self.watch_recursive(&disk_dir, &rel_dir);
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_sysfs_probe_and_inotify_watcher_work() {
        let snap = probe_linux_sysfs_power_thermal();
        #[cfg(target_os = "linux")]
        assert!(snap.is_linux);
        #[cfg(not(target_os = "linux"))]
        assert!(!snap.is_linux);

        let dir = tempfile::tempdir().unwrap();
        let watcher = LinuxInotifyWatcher::start(dir.path()).unwrap();
        std::fs::write(dir.path().join("watched.txt"), b"inotify-v1").unwrap();

        #[cfg(target_os = "linux")]
        {
            let events = watcher.drain_mutated_paths();
            assert!(
                events.iter().any(|p| p == "watched.txt"),
                "expected inotify event for watched.txt, got {events:?}"
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!(watcher.drain_mutated_paths().is_empty());
        }
    }
}
