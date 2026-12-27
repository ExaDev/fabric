//! Holds the workers of VMs to the time of the processors that each VM may use, with control groups of Linux.
//!
//! The kernel takes the processors from all threads of a worker when the time of a period is used up, and gives them back in the next. So every vCPU goes on to answer the interrupts of the others.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use rustix::io::Errno;

const ROOT: &str = "/sys/fs/cgroup";
/// The control group of this process and those that it starts, below the one of its service.
const OWN: &str = "fabricd";
/// The period of `cpu.max`, in microseconds.
const PERIOD_US: u64 = 10_000;
/// How long a control group may stay in use by threads and processes that are ending.
///
/// The kernel does not move a thread that is ending, not even with the rest of its process, and counts it in its control group until it is gone. Until then the control group refuses a controller for those below it with `EBUSY`. Only that error tells: a thread that is still counted can be missing in `cgroup.procs` and `cgroup.threads`.
const TASKS_END_IN: Duration = Duration::from_secs(5);

/// A control group that belongs to this process, with one below it for each VM that is held to its processors.
#[derive(Debug)]
pub(crate) struct CpuCgroups(PathBuf);

fn at<T>(path: &Path, result: io::Result<T>) -> Result<T, String> {
    result.map_err(|error| format!("{}: {error}", path.display()))
}

fn write(dir: &Path, file: &str, value: &str) -> Result<(), String> {
    let path = dir.join(file);
    at(&path, fs::write(&path, value))
}

/// Move every process of the control group `from` to `to`, also those that start meanwhile.
fn move_processes(from: &Path, to: &Path) -> Result<(), String> {
    let procs = from.join("cgroup.procs");
    loop {
        let pids = at(&procs, fs::read_to_string(&procs))?;
        if pids.is_empty() {
            return Ok(());
        }
        for pid in pids.lines() {
            match fs::write(to.join("cgroup.procs"), pid) {
                Err(error) if error.raw_os_error() != Some(Errno::SRCH.raw_os_error()) => {
                    return Err(format!("move process {pid} to {}: {error}", to.display()));
                }
                // It has ended, or it is there.
                Ok(()) | Err(_) => {}
            }
        }
    }
}

/// The control group in `/proc/<pid>/cgroup`, relative to the root of version 2.
fn unified(membership: &str) -> Option<&str> {
    membership.lines().find_map(|line| line.strip_prefix("0::/"))
}

/// Whether systemd leaves what is below the control group `dir` to its processes, which it marks with one of these attributes.
fn is_delegated(dir: &Path) -> bool {
    ["user.delegate", "trusted.delegate"].into_iter().any(|name| {
        let mut value = [0; 1];
        rustix::fs::getxattr(dir, name, &mut value[..]).is_ok_and(|len| value[..len] == *b"1")
    })
}

impl CpuCgroups {
    /// Take over the control group of the service that this process runs in.
    ///
    /// # Errors
    ///
    /// The service does not have `Delegate=yes`, or its control group has no `cpu` controller to give.
    pub(crate) fn adopt() -> Result<Self, String> {
        let membership = at(Path::new("/proc/self/cgroup"), fs::read_to_string("/proc/self/cgroup"))?;
        let own = unified(&membership).ok_or("this process is in no control group of version 2")?;
        let dir = Path::new(ROOT).join(own);
        if !is_delegated(&dir) {
            return Err(format!("{} is not delegated to this process, as `Delegate=yes` in its service does", dir.display()));
        }
        // A control group with processes gives no controller to those below it.
        let below = dir.join(OWN);
        at(&below, fs::create_dir_all(&below))?;
        let control = dir.join("cgroup.subtree_control");
        let deadline = Instant::now() + TASKS_END_IN;
        loop {
            move_processes(&dir, &below)?;
            match fs::write(&control, "+cpu") {
                Err(error) if error.raw_os_error() == Some(Errno::BUSY.raw_os_error()) && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(1));
                }
                enabled => return at(&control, enabled).map(|()| Self(dir)),
            }
        }
    }

    fn of(&self, vm_id: &str) -> PathBuf {
        self.0.join(format!("vm-{vm_id}"))
    }

    /// Hold the process `worker` of the VM `vm_id` to the time of `active` processors, with every thread that it starts.
    pub(crate) fn hold(&self, vm_id: &str, worker: u32, active: u32) -> Result<(), String> {
        let dir = self.of(vm_id);
        at(&dir, fs::create_dir_all(&dir))?;
        self.set_active(vm_id, active)?;
        write(&dir, "cgroup.procs", &worker.to_string())
    }

    /// Change the time of a VM that is held.
    pub(crate) fn set_active(&self, vm_id: &str, active: u32) -> Result<(), String> {
        write(&self.of(vm_id), "cpu.max", &format!("{} {PERIOD_US}", u64::from(active) * PERIOD_US))
    }

    /// Remove the control group of a VM whose worker has ended. One that was not held has none.
    pub(crate) fn remove(&self, vm_id: &str) -> Result<(), String> {
        let dir = self.of(vm_id);
        match fs::remove_dir(&dir) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(format!("{}: {error}", dir.display())),
            Ok(()) | Err(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{Read as _, Write as _};
    use std::process::{Child, Command, Stdio};

    #[test]
    fn the_control_group_of_version_2_is_found_beside_those_of_version_1() {
        assert_eq!(unified("12:cpu:/old\n0::/system.slice/fabricd.service\n"), Some("system.slice/fabricd.service"));
        assert_eq!(unified("12:cpu:/old\n"), None);
    }

    /// The control group of a VM, whose processes all end with this.
    struct Held<'a> {
        groups: &'a CpuCgroups,
        vm_id: &'static str,
        worker: Child,
    }

    impl Drop for Held<'_> {
        fn drop(&mut self) {
            write(&self.groups.of(self.vm_id), "cgroup.kill", "1").unwrap();
            // A worker that never came into the group is not killed with it.
            self.worker.kill().unwrap();
            self.worker.wait().unwrap();
            // What the worker started is not a child of this process, and ends on its own.
            let events = self.groups.of(self.vm_id).join("cgroup.events");
            while fs::read_to_string(&events).unwrap().contains("populated 1") {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    impl Held<'_> {
        /// The periods, those in which it was stopped, and the microseconds that it ran.
        fn stat(&self) -> [u64; 3] {
            let text = fs::read_to_string(self.groups.of(self.vm_id).join("cpu.stat")).unwrap();
            ["nr_periods ", "nr_throttled ", "usage_usec "]
                .map(|name| text.lines().find_map(|line| line.strip_prefix(name)).unwrap().parse().unwrap())
        }
    }

    #[test]
    #[ignore = "takes a service of systemd with Delegate=yes, and more than two processors"]
    fn a_vm_has_the_time_of_the_processors_that_it_may_use() {
        const PERIODS: u64 = 100;
        const POLLS: u32 = 3_000;
        const BUSY: &str = "read go; for n in 1 2 3; do while :; do :; done & done; while :; do :; done";

        // A process that has filled its memory takes long to end, and `cgroup.procs` does not list it in that time.
        let service = fs::read_to_string("/proc/self/cgroup").unwrap();
        let procs = Path::new(ROOT).join(unified(&service).unwrap()).join("cgroup.procs");
        let mut ending = Command::new("dd").args(["if=/dev/zero", "bs=1G", "count=1"]).stdout(Stdio::piped()).spawn().unwrap();
        ending.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
        ending.kill().unwrap();
        let pid = ending.id().to_string();
        while fs::read_to_string(&procs).unwrap().lines().any(|listed| listed == pid) {}

        let groups = CpuCgroups::adopt().unwrap();
        ending.wait().unwrap();
        let membership = fs::read_to_string("/proc/self/cgroup").unwrap();
        assert!(unified(&membership).unwrap().ends_with(OWN), "{membership}");

        let mut worker = Command::new("sh").args(["-c", BUSY]).stdin(Stdio::piped()).spawn().unwrap();
        groups.hold("a", worker.id(), 1).unwrap();
        worker.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let held = Held { groups: &groups, vm_id: "a", worker };
        for active in [1, 2] {
            groups.set_active("a", active).unwrap();
            let before = held.stat();
            let [periods, throttled, used] = (0..POLLS)
                .find_map(|_| {
                    thread::sleep(Duration::from_millis(20));
                    let now = held.stat();
                    let since = [0, 1, 2].map(|index| now[index] - before[index]);
                    (since[0] >= PERIODS).then_some(since)
                })
                .expect("the periods of the control group go on");
            assert!(throttled > periods / 2, "it was stopped in {throttled} of {periods} periods");
            // Half as much again for what the kernel gives out ahead, where four busy processes would use as much again at least.
            let allowed = periods * PERIOD_US * u64::from(active);
            assert!(used < allowed * 3 / 2, "{used} of {allowed}");
        }
        drop(held);
        groups.remove("a").unwrap();
        assert!(!groups.of("a").exists());
        groups.remove("a").unwrap();
    }
}
