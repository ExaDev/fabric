//! The locks that the programs of the guest hold on its files.

use std::fs;

/// How many record locks the programs of this guest hold: those of `fcntl`, whether of a process or of an open file description. `None` if the kernel does not say. Locks of `flock` are not among them.
///
/// The kernel leaves out the locks of processes that the PID namespace of the caller does not have, so only PID 1 of the guest and what shares its namespace see all.
pub(crate) fn held() -> Option<u32> {
    fs::read_to_string("/proc/locks").ok().map(|table| count(&table))
}

/// The same for the text of `/proc/locks`. A lock that is waited for has a line of its own, with an arrow after the number.
fn count(table: &str) -> u32 {
    let held = table.lines().filter(|line| matches!(line.split_whitespace().nth(1), Some("POSIX" | "OFDLCK")));
    held.map(|_| 1).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::MetadataExt;

    use rustix::fs::{FlockOperation, fcntl_lock, flock};

    /// The lines of the kernel about one file, whatever else runs on the machine of the test.
    fn lines_about(inode: u64) -> String {
        let table = fs::read_to_string("/proc/locks").unwrap();
        let file = format!(":{inode}");
        let about = table.lines().filter(|line| line.split_whitespace().any(|word| word.ends_with(&file)));
        about.map(|line| format!("{line}\n")).collect()
    }

    #[test]
    fn a_record_lock_is_counted_until_it_is_released() {
        let file = tempfile::tempfile().unwrap();
        let inode = file.metadata().unwrap().ino();
        flock(&file, FlockOperation::LockExclusive).unwrap();
        let other = lines_about(inode);
        assert_eq!((other.lines().count(), count(&other)), (1, 0), "{other}");

        fcntl_lock(&file, FlockOperation::LockExclusive).unwrap();
        assert_eq!(count(&lines_about(inode)), 1);
        assert!(held().is_some_and(|locks| locks >= 1));

        fcntl_lock(&file, FlockOperation::Unlock).unwrap();
        assert_eq!(count(&lines_about(inode)), 0);
    }

    #[test]
    fn who_waits_for_a_lock_holds_none() {
        let table = "\
            1: OFDLCK ADVISORY  WRITE -1 00:1a:7 0 EOF\n\
            2: POSIX  ADVISORY  READ  41 00:1a:8 0 9\n\
            2: -> POSIX  ADVISORY  WRITE 42 00:1a:8 0 9\n\
            3: LEASE  ACTIVE    READ  43 00:1a:9 0 EOF\n";
        assert_eq!(count(table), 2);
    }
}
