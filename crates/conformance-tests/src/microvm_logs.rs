//! What a test that failed shows of the microVMs of its daemon.

use std::fs;
use std::path::{Path, PathBuf};

/// How much of the end of a log is shown.
const SHOWN: usize = 8000;

/// Prints the microVM logs during panic unwinding. Keep this guard inside the lifetime of the test's temporary state directory.
#[must_use]
pub struct MicrovmLogsOnPanic(PathBuf);

impl MicrovmLogsOnPanic {
    /// Watch the directory in which the daemon or Cloud Hypervisor driver keeps its state.
    pub fn new(state: impl Into<PathBuf>) -> Self {
        Self(state.into())
    }
}

impl Drop for MicrovmLogsOnPanic {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let logs = microvm_logs(&self.0);
            if !logs.is_empty() {
                eprintln!("{logs}");
            }
        }
    }
}

/// The end of the console of every microVM of the daemon whose state is in `state`, and of what its VMM said. A VMM that ends and a guest that hangs up look the same to the daemon, and only these logs tell them apart.
///
/// The VMM makes these files for its own user only. A log that cannot be read is replaced by the reason.
pub fn microvm_logs(state: &Path) -> String {
    let mut shown = String::new();
    for machine in fs::read_dir(state.join("ch-vms")).into_iter().flatten().flatten() {
        for name in ["vmm.stderr.log", "serial.log"] {
            let log = machine.path().join(name);
            let end = match fs::read(&log) {
                Ok(text) if text.is_empty() => "(empty)".into(),
                Ok(text) => String::from_utf8_lossy(&text[text.len().saturating_sub(SHOWN)..]).into_owned(),
                Err(e) => e.to_string(),
            };
            shown += &format!("== {}\n{end}\n", log.display());
        }
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_of_both_logs_of_each_microvm_is_shown() {
        let state = tempfile::tempdir().unwrap();
        for (vm, vmm) in [("one", Some("the VMM of one")), ("two", None)] {
            let machine = state.path().join("ch-vms").join(vm);
            fs::create_dir_all(&machine).unwrap();
            fs::write(machine.join("serial.log"), format!("begin of {vm}{}end of {vm}", " ".repeat(SHOWN))).unwrap();
            if let Some(text) = vmm {
                fs::write(machine.join("vmm.stderr.log"), text).unwrap();
            }
        }
        let shown = microvm_logs(state.path());
        for expected in ["end of one", "the VMM of one", "end of two", "two/vmm.stderr.log\nNo such file"] {
            assert!(shown.contains(expected), "{expected}: {shown}");
        }
        assert!(!shown.contains("begin of"), "{shown}");
    }
}
