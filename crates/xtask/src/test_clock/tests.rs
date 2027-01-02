//! Every shape a bound on elapsed time has taken in this workspace fails, and assertions on work pass.

use super::*;
use crate::testutil::TempTree;

fn flagged(errors: &[String], word: &str) {
    assert_eq!(errors.len(), 1, "{errors:#?}");
    assert!(errors[0].contains(word), "{errors:#?}");
}

#[test]
fn a_bound_on_an_elapsed_call_fails() {
    let source = "#[test] fn t() { let t0 = now(); assert!(t0.elapsed().as_millis() < 10); }";
    flagged(&check_source("t.rs", true, source), "elapsed");
}

#[test]
fn a_bound_on_a_reported_elapsed_field_fails() {
    let source = "fn t(wake_elapsed_ms: u64) { assert!(wake_elapsed_ms < 100, \"slow\"); }";
    flagged(&check_source("t.rs", true, source), "wake_elapsed_ms");
}

#[test]
fn a_bound_on_a_latency_field_named_by_a_string_fails() {
    let source = "fn t(v: Json) { assert!(v[\"claim_latency_ms\"].as_u64().unwrap() < 10); }";
    flagged(&check_source("t.rs", true, source), "claim_latency_ms");
}

#[test]
fn an_assertion_is_reported_once_however_many_words_name_time() {
    let source = "fn t(wake_elapsed_ms: u64) { assert!(wake_elapsed_ms < 100, \"wake took {wake_elapsed_ms}ms\"); }";
    flagged(&check_source("t.rs", true, source), "wake_elapsed_ms");
}

#[test]
fn a_bound_across_several_lines_fails() {
    let source = "fn t(t0: Instant) {\n    assert!(\n        t0.elapsed()\n            < Duration::from_secs(5),\n        \"slow\"\n    );\n}";
    let errors = check_source("t.rs", true, source);
    flagged(&errors, "elapsed");
    assert!(errors[0].starts_with("t.rs:3:"), "{errors:#?}");
}

#[test]
fn the_other_assertion_macros_fail_too() {
    for macro_name in ["assert_eq", "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne"] {
        let source = format!("fn t(x: u64) {{ {macro_name}!(x.elapsed_ms(), 1); }}");
        assert_eq!(check_source("t.rs", true, &source).len(), 1, "{macro_name}");
    }
}

#[test]
fn assertions_on_work_pass() {
    let source = "fn t(bytes: u64, slots: usize) { assert_eq!(bytes, 42); assert!(slots == 1, \"one slot\"); }";
    assert_eq!(check_source("t.rs", true, source), Vec::<String>::new());
}

#[test]
fn a_reading_of_the_clock_outside_an_assertion_passes() {
    let source = "fn t() { let t0 = Instant::now(); let spent = t0.elapsed(); println!(\"{spent:?}\"); }";
    assert_eq!(check_source("t.rs", true, source), Vec::<String>::new());
}

#[test]
fn production_code_is_not_scanned() {
    let source = "fn measure(t0: Instant) -> u64 { assert!(t0.elapsed().as_secs() < 10); 0 }";
    assert_eq!(check_source("lib.rs", false, source), Vec::<String>::new());
}

#[test]
fn test_items_inside_production_files_are_scanned() {
    let module = "#[cfg(test)] mod tests { #[test] fn t(t0: Instant) { assert!(t0.elapsed().as_millis() < 5); } }";
    flagged(&check_source("lib.rs", false, module), "elapsed");
    let function = "#[test] fn t(t0: Instant) { assert!(t0.elapsed().as_millis() < 5); }";
    flagged(&check_source("lib.rs", false, function), "elapsed");
}

#[test]
fn the_workspace_walk_scans_tests_directories_and_the_test_items_of_sources() {
    let tree = TempTree::new("test-clock");
    tree.write("crates/a/tests/slow.rs", "fn t(t0: Instant) { assert!(t0.elapsed().as_millis() < 1); }");
    tree.write("crates/a/src/lib.rs", "pub fn f(t0: Instant) { assert!(t0.elapsed().as_millis() < 1); }");
    tree.write("crates/b/src/lib.rs", "#[cfg(test)] mod tests { #[test] fn t(t0: Instant) { assert!(t0.elapsed().as_millis() < 1); } }");
    tree.write("crates/c/tests/fine.rs", "fn t(n: u64) { assert_eq!(n, 1); }");
    let errors = run(tree.root()).unwrap_err();
    assert_eq!(errors.len(), 2, "{errors:#?}");
    assert!(errors[0].starts_with("crates/a/tests/slow.rs:1:"), "{errors:#?}");
    assert!(errors[1].starts_with("crates/b/src/lib.rs:1:"), "{errors:#?}");
}

#[test]
fn a_clean_workspace_passes() {
    let tree = TempTree::new("test-clock-clean");
    tree.write("crates/a/tests/fine.rs", "fn t(n: u64) { assert_eq!(n, 1); }");
    assert!(run(tree.root()).is_ok());
}
