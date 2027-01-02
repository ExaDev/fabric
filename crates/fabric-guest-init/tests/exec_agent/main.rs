#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! What becomes of a command that the exec hook hands over: it runs on a peer and its caller gets the output, or it runs here, and never both.
//!
//! The kernel of a test has no exec hook, so this program also plays the stub that the hook starts, as a process of its own with the streams of the caller. The agent refuses a process with several threads, and the test harness of Rust gives each test a thread. So this program has a main function instead of that harness.

#[cfg(target_os = "linux")]
mod linux;

#[cfg(not(target_os = "linux"))]
fn main() {}

/// Runs the tests whose name has the first argument that is no option, or all of them.
#[cfg(target_os = "linux")]
fn main() {
    if std::env::var_os(linux::AGENT).is_some() {
        linux::stand_in();
    }
    let wanted = std::env::args().skip(1).find(|argument| !argument.starts_with('-'));
    let mut failed = false;
    for (name, test) in linux::TESTS {
        if wanted.as_ref().is_some_and(|wanted| !name.contains(wanted)) {
            continue;
        }
        let passed = std::panic::catch_unwind(test).is_ok();
        println!("test {name} ... {}", if passed { "ok" } else { "FAILED" });
        failed |= !passed;
    }
    if failed {
        std::process::exit(101);
    }
}
