#![forbid(unsafe_code)]
//! Guest PID 1 daemon entrypoint (`fabric-guest-init`).

use std::process::ExitCode;

use fabric_guest_init::DaemonProtectionPolicy;
use fabric_guest_init::pid1::run_guest_init;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--check-policy") {
        let policy = DaemonProtectionPolicy::default();
        println!(
            "{}",
            serde_json::to_string(&policy).expect("serialize policy")
        );
        return ExitCode::SUCCESS;
    }

    match run_guest_init(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fabric-guest-init failed: {e}");
            ExitCode::FAILURE
        }
    }
}
