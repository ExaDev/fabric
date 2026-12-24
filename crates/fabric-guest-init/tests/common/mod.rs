use std::path::Path;
use std::process::Command;

/// Copies a program that a test then runs. A process of its own writes the copy: a file that this process has open for writing is inherited by a command that another test starts at that moment, and Linux runs no program that is open for writing.
pub fn copy_program(from: &Path, to: &Path) {
    let status = Command::new("cp").args([from, to]).status().unwrap();
    assert!(status.success(), "copy {} to {}: {status}", from.display(), to.display());
}
