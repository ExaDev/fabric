//! `fabric-vmm-worker` registers the host's continuous clock before it reads `BootTime::now()`: if `main` stops doing so, every lease and fencing deadline in the process silently reads the slewed fallback clock on macOS.
#![cfg(unix)]

use std::process::Command;

#[test]
fn the_vmm_worker_registers_the_host_clock_first() {
    let output = Command::new(env!("CARGO_BIN_EXE_fabric-vmm-worker"))
        .arg("--print-clock-source")
        .output()
        .expect("run the binary");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // On macOS the clock is supplied by `fabric-macos-ffi`, so a process that skipped its registration reports the fallback. Elsewhere the host clock is fixed, and the diagnostic must still reach this process.
    let expected = if cfg!(target_os = "macos") {
        "registered"
    } else {
        fabric_schema::clock::clock_source_name()
    };
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), expected);
}
