#![forbid(unsafe_code)]
//! Guest PID 1 daemon entrypoint (`fabric-guest-init`).

use fabric_guest_init::{DaemonProtectionPolicy, GuestLifecycleMachine, PRESSURE_SOCKET_PATH};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--check-policy") {
        let policy = DaemonProtectionPolicy::default();
        println!(
            "{}",
            serde_json::to_string(&policy).expect("serialize policy")
        );
        return;
    }

    let cvm = args.iter().any(|a| a == "--cvm");
    let machine = GuestLifecycleMachine::new(cvm);
    println!(
        "fabric-guest-init ready (cvm={}, pressure_sock={}, state={:?})",
        machine.cvm_mode, PRESSURE_SOCKET_PATH, machine.state
    );
}
