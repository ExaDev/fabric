//! A command that runs elsewhere gets the signals of the program that stands in for it here, and that program ends the way the command did.

use std::io;

use fabric_schema::guest_rpc::{GuestExecId, GuestFleetReq, GuestFleetResp};

use crate::seams::FleetStream;

/// Signals that were sent to a command, by the bit that [`fabric_schema::exec::SignalState`] gives them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SentSignals(u64);

/// Time between attempts to signal a command that is not running yet.
#[cfg(target_os = "linux")]
pub(crate) const SIGNAL_RETRY: rustix::event::Timespec =
    rustix::event::Timespec { tv_sec: 0, tv_nsec: 100_000_000 };

/// An id that no other command has.
pub(crate) fn new_exec_id() -> io::Result<GuestExecId> {
    use std::io::Read;

    let mut id = [0; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut id)?;
    Ok(GuestExecId(id))
}

/// Send `request`, which starts the command `exec_id`, and wait for its answer. Until then the signals of this process go to the command instead, each over a connection of its own that `connect` makes.
///
/// A signal that reached nobody acts on this process if the command did not start, which ends this process by default.
///
/// The caller has a single thread, and read the signal state that the command starts with before this call.
#[cfg(target_os = "linux")]
pub(crate) fn ask_with_signals(
    mut fleet: Box<dyn FleetStream>,
    request: &GuestFleetReq,
    exec_id: GuestExecId,
    connect: impl Fn() -> io::Result<Box<dyn FleetStream>>,
) -> io::Result<(GuestFleetResp, SentSignals)> {
    use std::collections::VecDeque;

    use fabric_linux_ffi::process_state::send_signal;
    use fabric_linux_ffi::signals::{HeldSignal, HeldSignals};
    use rustix::event::{PollFd, PollFlags, poll};
    use rustix::io::retry_on_intr;

    use crate::agent::{read_frame, write_frame};
    use crate::seams::ask_fleet;

    const SIGPIPE: u32 = 13;
    const SIGCHLD: u32 = 17;
    const SIGTSTP: u32 = 20;
    const SIGTTIN: u32 = 21;
    const SIGTTOU: u32 = 22;
    /// The kernel sends the first to a program that writes to a closed connection, and the second to one whose child ends. Neither is meant for the command.
    const OWN: u64 = 1 << (SIGPIPE - 1) | 1 << (SIGCHLD - 1);

    let mut held = HeldSignals::hold(!OWN)?;
    write_frame(&mut fleet, request)?;

    let mut waiting: VecDeque<HeldSignal> = VecDeque::new();
    let mut sent = SentSignals::default();
    let answer = loop {
        let mut ready = [PollFd::new(&fleet, PollFlags::IN), PollFd::new(&held, PollFlags::IN)];
        let limit = (!waiting.is_empty()).then_some(&SIGNAL_RETRY);
        retry_on_intr(|| poll(&mut ready, limit))?;
        // Also readable once the host is gone, which the read then reports.
        if !ready[0].revents().is_empty() {
            break read_frame(&mut fleet)?;
        }
        let mut stopping = Vec::new();
        while let Some(signal) = held.read()? {
            if !waiting.contains(&signal) {
                waiting.push_back(signal);
            }
            if [SIGTSTP, SIGTTIN, SIGTTOU].contains(&signal.number) {
                stopping.push(signal.number);
            }
        }
        while let Some(&HeldSignal { number, from_kernel }) = waiting.front() {
            let signal = GuestFleetReq::FleetSignal { exec_id, signal: number, all: from_kernel };
            let answer = connect().and_then(|fleet| ask_fleet(fleet, &signal));
            if !matches!(answer, Ok(GuestFleetResp::Ack)) {
                break;
            }
            sent.0 |= 1 << (number - 1);
            waiting.pop_front();
        }
        // Whoever waits for this process sees the command stop.
        for signal in stopping {
            held.act_on(signal)?;
        }
    };
    drop(held);
    if matches!(answer, GuestFleetResp::NotStarted { .. }) {
        for signal in waiting {
            send_signal(std::process::id(), false, signal.number)?;
        }
    }
    Ok((answer, sent))
}

/// End this process like a command that ended with `exit_code`, or return the code to exit with. `sent` are the signals that the command got from here.
///
/// The agent reports a command that signal `n` ended as `128 + n`, which a command can also return by itself. It counts as ended by the signal if it got that signal from here.
#[cfg(target_os = "linux")]
pub(crate) fn end_like(exit_code: i32, sent: SentSignals) -> i32 {
    use fabric_linux_ffi::process_state::send_signal;
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    let ended_by = (1..=64u32)
        .filter(|signal| sent.0 & 1 << (signal - 1) != 0)
        .find(|&signal| i64::from(exit_code) == 128 + i64::from(signal));
    if let Some(signal) = ended_by {
        // The memory of this process says nothing about the command.
        let no_core = Rlimit { current: Some(0), ..getrlimit(Resource::Core) };
        let _ = setrlimit(Resource::Core, no_core);
        let _ = send_signal(std::process::id(), false, signal);
    }
    exit_code
}

/// A command starts with the state of this process, which only Linux reports, so there is none to signal.
#[cfg(not(target_os = "linux"))]
pub(crate) fn ask_with_signals(
    _fleet: Box<dyn FleetStream>,
    _request: &GuestFleetReq,
    _exec_id: GuestExecId,
    _connect: impl Fn() -> io::Result<Box<dyn FleetStream>>,
) -> io::Result<(GuestFleetResp, SentSignals)> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "signals are forwarded only on Linux"))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn end_like(exit_code: i32, _sent: SentSignals) -> i32 {
    exit_code
}
