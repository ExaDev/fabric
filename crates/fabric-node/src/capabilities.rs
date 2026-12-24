//! What this daemon understands beyond the first form of its requests.
//!
//! A daemon that does not know a field skips it, and a client or peer cannot tell from the answer. The names here let it find out before it relies on one.

use crate::daemon::PeerFrameOp;
#[cfg(unix)]
use crate::daemon::VmCommand;

/// Process state on `VmExec` and `VmShell`, and the environment of `VmShell`.
pub const PROCESS_STATE: &str = "process_state";
/// `VmSignal`, and the id on `VmExec` and `VmShell` that it names a command by.
pub const VM_SIGNAL: &str = "vm_signal";
/// `root` on `VmExec` and `VmShell`.
pub const EXEC_ROOT: &str = "exec_root";
/// `pid_namespace` on `VmExec` and `VmShell`.
pub const PID_NAMESPACE: &str = "pid_namespace";
/// `PlanBorrowDrain`.
pub const PLAN_BORROW_DRAIN: &str = "plan_borrow_drain";
/// Process state and an id on commands that a peer runs in a warm microVM.
pub const OFFLOAD_PROCESS_STATE: &str = "offload_process_state";

/// A control request by its index, with the index of one of its fields, or `None` for the request itself.
type ControlAddition = (u32, Option<u64>);

/// Each name with the control requests and peer requests it stands for. Everything added to those since the list exists is in here.
const CAPABILITIES: [(&str, &[ControlAddition], &[PeerFrameOp]); 6] = [
    (
        PROCESS_STATE,
        &[(18, Some(6)), (19, Some(6)), (19, Some(8))],
        &[PeerFrameOp::VmExecProcessRemote, PeerFrameOp::VmShellProcessRemote],
    ),
    (
        VM_SIGNAL,
        &[(18, Some(5)), (19, Some(7)), (36, None)],
        &[PeerFrameOp::VmSignalRemote],
    ),
    (
        EXEC_ROOT,
        &[(18, Some(7)), (19, Some(9))],
        &[PeerFrameOp::VmExecRootRemote, PeerFrameOp::VmShellRootRemote],
    ),
    (
        PID_NAMESPACE,
        &[(18, Some(8)), (19, Some(10))],
        &[PeerFrameOp::VmExecPidNamespaceRemote, PeerFrameOp::VmShellPidNamespaceRemote],
    ),
    (PLAN_BORROW_DRAIN, &[(37, None)], &[]),
    (
        OFFLOAD_PROCESS_STATE,
        &[],
        &[
            PeerFrameOp::ExecRunProcess,
            PeerFrameOp::ExecBinaryProcessRemote,
            PeerFrameOp::ExecNotStarted,
        ],
    ),
];

/// Every name, as a daemon reports them.
pub(crate) fn names() -> Vec<String> {
    CAPABILITIES.iter().map(|(name, ..)| (*name).to_string()).collect()
}

/// The name a peer has to report before it is sent `op`, or `None` for one that every peer understands.
pub(crate) fn needed_for(op: PeerFrameOp) -> Option<&'static str> {
    CAPABILITIES.iter().find(|(_, _, ops)| ops.contains(&op)).map(|(name, ..)| *name)
}

/// The names a daemon has to report before it is sent `command`.
#[cfg(unix)]
pub(crate) fn needed_by(command: &VmCommand) -> Vec<&'static str> {
    // The environment is newer than `VmShell` itself.
    let has_state = command.process.is_some() || !command.env.is_empty();
    [
        (has_state, PROCESS_STATE),
        (command.exec_id.is_some(), VM_SIGNAL),
        (command.root.is_some(), EXEC_ROOT),
        (command.pid_namespace, PID_NAMESPACE),
    ]
    .into_iter()
    .filter_map(|(needed, name)| needed.then_some(name))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::DaemonControlReq;
    use minicbor::{Decode, Encoder};

    fn is_named(addition: ControlAddition) -> bool {
        CAPABILITIES.iter().any(|(_, additions, _)| additions.contains(&addition))
    }

    /// Whether `T` has a variant for the request encoded in `bytes`, whatever else is wrong with it.
    fn is_known<'b, T: Decode<'b, ()>>(bytes: &'b [u8]) -> bool {
        !minicbor::decode::<T>(bytes).is_err_and(|e| e.is_unknown_variant())
    }

    /// Fields of an encoded request, which are those up to the last one set.
    fn field_count(request: &DaemonControlReq) -> u64 {
        let bytes = minicbor::to_vec(request).unwrap();
        let mut decoder = minicbor::Decoder::new(&bytes);
        assert_eq!(decoder.array().unwrap(), Some(2));
        decoder.u32().unwrap();
        decoder.array().unwrap().unwrap()
    }

    #[test]
    fn every_control_request_since_vm_signal_has_a_name() {
        let is_request = |index: u32| {
            let mut encoder = Encoder::new(Vec::new());
            encoder.array(2).unwrap().u32(index).unwrap().array(0).unwrap();
            is_known::<DaemonControlReq>(encoder.writer())
        };
        assert!(is_request(36), "VmSignal is a request");
        for index in (36..).take_while(|&index| is_request(index)) {
            assert!(is_named((index, None)), "request {index} has no name");
        }
    }

    #[test]
    fn every_field_added_to_a_guest_command_has_a_name() {
        // A new field has to be set here before this compiles, and named before it passes.
        let exec = DaemonControlReq::VmExec {
            vm_id_hex: String::new(),
            argv: Vec::new(),
            cwd: Some(String::new()),
            env: Vec::new(),
            stdin: Vec::new(),
            exec_id: Some(fabric_schema::guest_rpc::GuestExecId([1; 16])),
            process: Some(Default::default()),
            root: Some(String::new()),
            pid_namespace: Some(true),
        };
        let shell = DaemonControlReq::VmShell {
            vm_id_hex: String::new(),
            argv: Vec::new(),
            cwd: Some(String::new()),
            tty: Some(true),
            rows: Some(1),
            cols: Some(1),
            env: Some(Vec::new()),
            exec_id: Some(fabric_schema::guest_rpc::GuestExecId([1; 16])),
            process: Some(Default::default()),
            root: Some(String::new()),
            pid_namespace: Some(true),
        };
        for (index, request, first_added) in [(18, exec, 5), (19, shell, 6)] {
            let count = field_count(&request);
            assert!(count > first_added, "request {index} has {count} fields");
            for field in first_added..count {
                assert!(is_named((index, Some(field))), "field {field} of request {index} has no name");
            }
        }
    }

    #[test]
    fn every_peer_request_since_process_state_has_a_name() {
        let decode = |index: u32| {
            let mut encoder = Encoder::new(Vec::new());
            encoder.u32(index).unwrap();
            minicbor::decode::<PeerFrameOp>(encoder.writer()).ok()
        };
        let first = PeerFrameOp::VmExecProcessRemote as u32;
        assert_eq!(decode(first), Some(PeerFrameOp::VmExecProcessRemote));
        for op in (first..).map_while(decode) {
            assert!(needed_for(op).is_some(), "{op:?} has no name");
        }
        assert_eq!(needed_for(PeerFrameOp::ExecRun), None);
    }
}
