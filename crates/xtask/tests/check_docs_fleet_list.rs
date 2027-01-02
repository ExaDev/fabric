//! The `check-docs` command line: a skipped fleet-identifier check is reported, and the flag and `CI_REQUIRE_FLEET_LIST` make it an error.
//!
//! The documents are pinned by hash, which a checkout that rewrites line endings changes, so the outcome of the whole check is asserted only off Windows; what the command prints and how it treats a required list are asserted everywhere.

use std::path::Path;
use std::process::{Command, Output};

const FILE_VAR: &str = "FABRIC_FLEET_IDENTIFIERS_FILE";
const REQUIRE_VAR: &str = "CI_REQUIRE_FLEET_LIST";

/// Runs `xtask check-docs` with both variables cleared (the CI job exports the file variable to every later step) and then `env` and `args` applied.
fn check_docs(env: &[(&str, &Path)], args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
    command
        .arg("check-docs")
        .args(args)
        .env_remove(FILE_VAR)
        .env_remove(REQUIRE_VAR)
        .env_remove("GITHUB_ACTIONS");
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().expect("run xtask")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn an_unset_list_prints_that_the_check_was_skipped() {
    let output = check_docs(&[], &[]);
    let stdout = text(&output.stdout);
    assert!(stdout.contains("fleet-identifier check SKIPPED"), "{stdout}");
    #[cfg(not(windows))]
    assert!(output.status.success(), "{}", text(&output.stderr));
}

fn assert_refused_as_required(output: &Output) {
    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.contains(FILE_VAR) && stderr.contains("required"), "{stderr}");
}

#[test]
fn a_required_list_that_is_unset_fails_by_flag() {
    assert_refused_as_required(&check_docs(&[], &["--require-fleet-list"]));
}

#[test]
fn a_required_list_that_is_unset_fails_by_variable() {
    assert_refused_as_required(&check_docs(&[(REQUIRE_VAR, Path::new("1"))], &[]));
}

#[test]
fn another_value_of_the_variable_does_not_require_the_list() {
    let output = check_docs(&[(REQUIRE_VAR, Path::new("0"))], &[]);
    assert!(text(&output.stdout).contains("SKIPPED"));
}

/// The list reaches every document through the command, not only through the library function.
#[cfg(not(windows))]
#[test]
fn a_supplied_list_is_enforced_through_the_command() {
    let dir = std::env::temp_dir().join(format!("xtask-fleet-list-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create the list directory");
    let unmatched = dir.join("unmatched.txt");
    let matching = dir.join("matching.txt");
    std::fs::write(&unmatched, "# no document contains this\nzzqx-unmatched-identifier\n").expect("write");
    // Every document describes the architecture, so this word is a seeded fleet identifier.
    std::fs::write(&matching, "architecture\n").expect("write");

    let passes = check_docs(&[(FILE_VAR, &unmatched)], &["--require-fleet-list"]);
    assert!(text(&passes.stdout).contains("ran against 1 identifiers"), "{}", text(&passes.stdout));
    assert!(passes.status.success(), "{}", text(&passes.stderr));

    let fails = check_docs(&[(FILE_VAR, &matching)], &[]);
    assert!(!fails.status.success());
    assert!(text(&fails.stderr).contains("operator fleet-identifier list"), "{}", text(&fails.stderr));
    std::fs::remove_dir_all(&dir).expect("remove the list directory");
}
