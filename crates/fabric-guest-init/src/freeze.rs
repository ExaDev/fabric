//! Stops the workloads of the guest while its host sleeps, and starts them again when what the guest holds is right again.
//!
//! The workloads are in the control groups below the root one. PID 1 and the agent are in the root one and go on.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use rustix::time::{ClockId, Timespec, clock_settime};

const CGROUPS: &str = "/sys/fs/cgroup";
/// How long a control group has to come to a stop. A process stops only once a call that waits for a device has ended.
const LIMIT: Duration = Duration::from_secs(3);

/// Stop every workload. When it returns, none runs.
///
/// # Errors
///
/// A control group did not stop in time. All of them stay about to stop, until [`thaw_workloads`].
pub fn freeze_workloads() -> io::Result<()> {
    freeze(&workloads()?, LIMIT)
}

/// Set the clock to `unix_ms`, let go of every page that a file system may have changed meanwhile, and only then start the workloads again.
///
/// # Errors
///
/// A step failed, and the workloads stay stopped.
pub fn thaw_workloads(unix_ms: u64) -> io::Result<()> {
    let time = Timespec { tv_sec: (unix_ms / 1_000).cast_signed(), tv_nsec: (unix_ms % 1_000 * 1_000_000).cast_signed() };
    clock_settime(ClockId::Realtime, time).map_err(|e| io::Error::new(io::Error::from(e).kind(), format!("set the clock: {e}")))?;
    // The kernel keeps dirty pages, so they are written first.
    rustix::fs::sync();
    let caches = Path::new("/proc/sys/vm/drop_caches");
    in_file(caches, fs::write(caches, "3"))?;
    start_workloads()
}

/// Whether every workload was stopped and not started again since.
pub(crate) fn are_stopped() -> io::Result<bool> {
    for group in workloads()? {
        if !is_frozen(&group)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Start the workloads again in a guest that went on running, whose clock and caches are right.
///
/// # Errors
///
/// A control group did not take it. Some workloads may be stopped still.
pub fn start_workloads() -> io::Result<()> {
    for group in workloads()? {
        set_frozen(&group, false)?;
    }
    Ok(())
}

/// The control groups directly below the root one, without that of this process, which would stop itself.
fn workloads() -> io::Result<Vec<PathBuf>> {
    let own = fs::read_to_string("/proc/self/cgroup")?;
    let mut groups = Vec::new();
    for entry in fs::read_dir(CGROUPS)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.file_name().to_str() != top_group(&own) {
            groups.push(entry.path());
        }
    }
    Ok(groups)
}

/// The control group directly below the root one that a process is in, by its `/proc/<pid>/cgroup`.
fn top_group(cgroup: &str) -> Option<&str> {
    let path = cgroup.lines().find_map(|line| line.strip_prefix("0::/"))?;
    path.split('/').next().filter(|name| !name.is_empty())
}

fn freeze(groups: &[PathBuf], limit: Duration) -> io::Result<()> {
    for group in groups {
        set_frozen(group, true)?;
    }
    let deadline = Instant::now() + limit;
    for group in groups {
        while !is_frozen(group)? {
            if Instant::now() >= deadline {
                return Err(io::Error::other(format!("{} did not stop in time", group.display())));
            }
            sleep(Duration::from_millis(2));
        }
    }
    Ok(())
}

fn set_frozen(group: &Path, frozen: bool) -> io::Result<()> {
    let file = group.join("cgroup.freeze");
    in_file(&file, fs::write(&file, if frozen { "1" } else { "0" }))
}

fn is_frozen(group: &Path) -> io::Result<bool> {
    let file = group.join("cgroup.events");
    let events = in_file(&file, fs::read_to_string(&file))?;
    Ok(events.lines().any(|line| line == "frozen 1"))
}

fn in_file<T>(path: &Path, result: io::Result<T>) -> io::Result<T> {
    result.map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_does_not_stop_itself() {
        assert_eq!(top_group("0::/\n"), None);
        assert_eq!(top_group("0::/system.slice/agent.service\n"), Some("system.slice"));
        assert_eq!(top_group("1:cpu:/other\n0::/fabric\n"), Some("fabric"));
    }
}
