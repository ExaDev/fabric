#![forbid(unsafe_code)]
//! Guest PID 1 daemon entrypoint (`fabric-guest-init`).

use std::process::ExitCode;

use fabric_guest_init::DaemonProtectionPolicy;
#[cfg(unix)]
use fabric_guest_init::agent::{run_ns_exec_helper, run_offload_cli, run_pty_exec_helper};
#[cfg(unix)]
use fabric_guest_init::devtrap::run_devtrap_exec;
#[cfg(unix)]
use fabric_guest_init::held_connection::{HOLD_ARG, hold};
#[cfg(unix)]
use fabric_guest_init::pid1::run_guest_init;
#[cfg(unix)]
use fabric_guest_init::seams::{
    handle_udhcpc_event, run_fabric_gpu, run_fabric_pool, run_nvidia_smi, run_stub_exec,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if matches!(args.get(1).map(String::as_str), Some("--version" | "-V")) {
        println!("fabric-guest-init {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    // First, because the arguments after the name of a helper belong to a guest command.
    #[cfg(unix)]
    {
        if args.get(1).map(String::as_str) == Some("__pty-exec") {
            let code = run_pty_exec_helper(&args[2..]);
            return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
        }
        if args.get(1).map(String::as_str) == Some("__ns-exec") {
            let code = run_ns_exec_helper(&args[2..]);
            return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
        }
        if args.get(1).map(String::as_str) == Some("__devtrap-exec") {
            let code = run_devtrap_exec(&args[2..]);
            return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
        }
        if args.get(1).map(String::as_str) == Some("__stub-exec") {
            let code = run_stub_exec(&args[2..]);
            return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
        }
        if args.get(1).map(String::as_str) == Some(HOLD_ARG) {
            let code = hold(&args[2..]);
            return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
        }
    }
    if args.iter().any(|a| a == "--check-policy") {
        let policy = DaemonProtectionPolicy::default();
        println!(
            "{}",
            serde_json::to_string(&policy).expect("serialize policy")
        );
        return ExitCode::SUCCESS;
    }
    #[cfg(unix)]
    {
        if matches!(
            args.get(1).map(String::as_str),
            Some("deconfig" | "bound" | "renew" | "nak" | "leasefail")
        ) {
            let code = handle_udhcpc_event(&args[1]);
            return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
        }
        if let Some(arg0) = args.first() {
            let base = std::path::Path::new(arg0)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if base == "fabric-offload" || base == "fabric-ctl" {
                let code = run_offload_cli(&args[1..]);
                return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
            }
            if base == "stub-exec" {
                let code = run_stub_exec(&args[1..]);
                return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
            }
            if base == "nvidia-smi" {
                let code = run_nvidia_smi(&args[1..]);
                return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
            }
            if base == "fabric-gpu" {
                let code = run_fabric_gpu(&args[1..]);
                return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
            }
            if base == "fabric-pool" {
                let code = run_fabric_pool(&args[1..]);
                return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
            }
        }
        if args.get(1).map(String::as_str) == Some("offload") {
            let code = run_offload_cli(&args[2..]);
            return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
        }

        match run_guest_init(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("fabric-guest-init failed: {e}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(unix))]
    {
        eprintln!("fabric-guest-init PID 1 requires Linux/Unix");
        ExitCode::FAILURE
    }
}
