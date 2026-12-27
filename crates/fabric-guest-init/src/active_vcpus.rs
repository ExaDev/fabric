//! Holds everything that runs in the guest to the first of its vCPUs, which all stay online.
//!
//! A guest that may move to other processors cannot take a vCPU offline, because its kernel could not bring it up again there. The control groups below the root one confine what is in them. No limit is possible on the root one, so its processes have an affinity instead, which what they start inherits and keeps in any control group.

use std::fs;
use std::io;
use std::ops::Range;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use rustix::io::Errno;
use rustix::process::Pid;
use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};

const CGROUPS: &str = "/sys/fs/cgroup";
/// `PF_KTHREAD` in the flags of a process: a thread of the kernel, which keeps to vCPUs of its own choice.
const KERNEL_THREAD: u64 = 0x0020_0000;

/// The number that was set last, or `None` before the first.
static ACTIVE: Mutex<Option<u32>> = Mutex::new(None);

/// Let every process use only the vCPUs below `count`. When it returns, each does.
///
/// # Errors
///
/// `count` is 0 or more than there are online, or the kernel has no `cpuset` controller.
pub fn set_active_vcpus(count: u32) -> io::Result<()> {
    let online = fs::read_to_string("/sys/devices/system/cpu/online")?;
    let online = first_online(&online).ok_or_else(|| io::Error::other(format!("cannot read the online vCPUs {online:?}")))?;
    if !(1..=online).contains(&count) {
        return Err(io::Error::other(format!("{count} vCPUs are to be used, and {online} are online")));
    }
    let mut active = ACTIVE.lock().unwrap_or_else(PoisonError::into_inner);
    confine_control_groups(count)?;
    let before = set_of(0..active.unwrap_or(online));
    let after = set_of(0..count);
    // A process that starts another one meanwhile may hand on what it had, which the next pass finds.
    while confine_threads(&before, &after)? {}
    *active = Some(count);
    Ok(())
}

/// How many vCPUs are online from the first on, in the format of `/sys/devices/system/cpu/online`.
fn first_online(list: &str) -> Option<u32> {
    let first = list.trim().split(',').next()?;
    let last = first.strip_prefix("0-").or_else(|| first.strip_prefix('0').filter(|rest| rest.is_empty()).map(|_| "0"))?;
    last.parse::<u32>().ok()?.checked_add(1)
}

fn set_of(vcpus: Range<u32>) -> CpuSet {
    let mut set = CpuSet::new();
    for vcpu in vcpus {
        set.set(vcpu as usize);
    }
    set
}

fn in_file<T>(path: &Path, result: io::Result<T>) -> io::Result<T> {
    result.map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

fn confine_control_groups(count: u32) -> io::Result<()> {
    let controllers = Path::new(CGROUPS).join("cgroup.subtree_control");
    in_file(&controllers, fs::write(&controllers, "+cpuset"))?;
    for entry in fs::read_dir(CGROUPS)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let limit = entry.path().join("cpuset.cpus");
            in_file(&limit, fs::write(&limit, format!("0-{}", count - 1)))?;
        }
    }
    Ok(())
}

/// Make one pass over all threads of the guest. Returns whether one of them had to change.
fn confine_threads(before: &CpuSet, after: &CpuSet) -> io::Result<bool> {
    let mut changed = false;
    for process in numbers_in(Path::new("/proc"))? {
        let dir = Path::new("/proc").join(process.to_string());
        let Some(stat) = unless_ended(fs::read_to_string(dir.join("stat")))? else { continue };
        if flags(&stat).is_none_or(|flags| flags & KERNEL_THREAD != 0) {
            continue;
        }
        let Some(threads) = unless_ended(numbers_in(&dir.join("task")))? else { continue };
        for thread in threads.into_iter().filter_map(Pid::from_raw) {
            let Some(has) = unless_ended(sched_getaffinity(Some(thread)).map_err(io::Error::from))? else { continue };
            let Some(gets) = confined(&has, before, after) else { continue };
            unless_ended(sched_setaffinity(Some(thread), &gets).map_err(io::Error::from))?;
            changed = true;
        }
    }
    Ok(changed)
}

/// The affinity that a thread gets in place of `has`, or `None` if it keeps that. One that chose vCPUs for itself keeps those of them that it may use.
fn confined(has: &CpuSet, before: &CpuSet, after: &CpuSet) -> Option<CpuSet> {
    let mut both = CpuSet::new();
    for vcpu in 0..CpuSet::MAX_CPU {
        if has.is_set(vcpu) && after.is_set(vcpu) {
            both.set(vcpu);
        }
    }
    let gets = if has == before || both.count() == 0 { *after } else { both };
    (gets != *has).then_some(gets)
}

/// The names of the entries of `dir` that are numbers.
fn numbers_in(dir: &Path) -> io::Result<Vec<i32>> {
    let mut numbers = Vec::new();
    for entry in fs::read_dir(dir)? {
        if let Some(number) = entry?.file_name().to_str().and_then(|name| name.parse().ok()) {
            numbers.push(number);
        }
    }
    Ok(numbers)
}

/// The flags of a process in its `/proc/<pid>/stat`, whose second field is a name in brackets that may have any character in it.
fn flags(stat: &str) -> Option<u64> {
    let (_, after_name) = stat.rsplit_once(')')?;
    after_name.split_whitespace().nth(6)?.parse().ok()
}

/// `None` if what was asked about has ended.
fn unless_ended<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(Errno::SRCH.raw_os_error()) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_online_vcpus_are_counted_from_the_first() {
        for (list, count) in [("0-7\n", Some(8)), ("0\n", Some(1)), ("0-3,6\n", Some(4)), ("0,2-3\n", Some(1)), ("", None), ("1-3", None)] {
            assert_eq!(first_online(list), count, "{list:?}");
        }
    }

    #[test]
    fn a_thread_has_the_vcpus_in_use_and_keeps_its_own_choice_of_them() {
        let (four, two) = (set_of(0..4), set_of(0..2));
        assert_eq!(confined(&four, &four, &two), Some(two), "it had all");
        assert_eq!(confined(&two, &two, &four), Some(four), "it grows with the guest");
        assert_eq!(confined(&set_of(1..2), &two, &four), None, "it chose this one");
        assert_eq!(confined(&set_of(1..3), &four, &two), Some(set_of(1..2)));
        assert_eq!(confined(&set_of(2..4), &set_of(0..8), &two), Some(two), "none of its choice is left");
        assert_eq!(confined(&two, &two, &two), None);
    }

    #[test]
    fn the_flags_come_after_a_name_with_brackets() {
        let stat = "2 (a) b (c)) S 0 0 0 0 -1 2129984 0 0";
        assert_eq!(flags(stat).map(|flags| flags & KERNEL_THREAD), Some(KERNEL_THREAD));
        let own = fs::read_to_string("/proc/self/stat").unwrap();
        assert_eq!(flags(&own).map(|flags| flags & KERNEL_THREAD), Some(0));
    }
}
