//! Commands of the guest agent that are running under a name, and the signals sent to them.

use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::process::{Child, ExitStatus};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError, Weak};

use fabric_linux_ffi::root_dir::PidNamespace;
use fabric_schema::guest_rpc::GuestExecId;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::retry_on_intr;
use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};

/// Running commands by name, with the first process of each. It has none while the command is being started.
static RUNNING: LazyLock<Mutex<BTreeMap<GuestExecId, Option<u32>>>> = LazyLock::new(Mutex::default);

fn running() -> MutexGuard<'static, BTreeMap<GuestExecId, Option<u32>>> {
    // Every change to the map is a single call, so a panic elsewhere cannot leave it half done.
    RUNNING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The place of one command among the running ones, given up when dropped. A command without a name has none and cannot be signalled.
pub(crate) struct CommandSlot(Option<GuestExecId>);

impl CommandSlot {
    /// Fails if a command of that name is running already.
    pub(crate) fn reserve(exec_id: Option<GuestExecId>) -> io::Result<Self> {
        if let Some(id) = exec_id {
            let mut running = running();
            if running.contains_key(&id) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a command with this id is running already",
                ));
            }
            running.insert(id, None);
        }
        Ok(Self(exec_id))
    }

    /// Let signals reach `child`.
    pub(crate) fn started(&self, child: &Child) {
        if let Some(id) = self.0 {
            running().insert(id, Some(child.id()));
        }
    }

    /// Wait for `child` to end and for `outputs`, the reading ends of its output, to have no writer left, then reap it. An output that its reader has given up is not waited for. What was written before may still be unread.
    ///
    /// The child stays a zombie until its slot is given up, so a signal can never reach an unrelated process that was given its number. While something holds the output open, a signal to the group still reaches whatever the command left running.
    ///
    /// This does not wait for the readers, which may wait for a client that takes nothing: the first process of a PID namespace cannot complete its end before every command that joined it is reaped.
    pub(crate) fn finish(self, mut child: Child, outputs: &[Weak<File>]) -> io::Result<ExitStatus> {
        let ended = has_ended(Pid::from_child(&child), WaitIdOptions::empty());
        let released = outputs.iter().try_for_each(wait_for_last_writer);
        drop(self);
        // Whatever went wrong above, the child is reaped.
        let status = child.wait();
        ended?;
        released?;
        status
    }
}

/// Whether the child `pid` of this process has ended, without reaping it. Waits for its end unless `options` say otherwise.
fn has_ended(pid: Pid, options: WaitIdOptions) -> io::Result<bool> {
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | options;
    Ok(retry_on_intr(|| waitid(WaitId::Pid(pid), options))?.is_some())
}

/// Wait until nothing can write to what `output` reads from, or its reader has given it up.
fn wait_for_last_writer(output: &Weak<File>) -> io::Result<()> {
    /// How often to look whether the reader is still there. The last writer is noticed at once.
    const READER_CHECK: Timespec = Timespec { tv_sec: 0, tv_nsec: 100_000_000 };

    while let Some(output) = output.upgrade() {
        // The end of the last writer is reported whether it is asked for or not, and data to read is not asked for.
        let mut polled = [PollFd::new(&*output, PollFlags::empty())];
        retry_on_intr(|| poll(&mut polled, Some(&READER_CHECK)))?;
        if !polled[0].revents().is_empty() && output.metadata().is_err() {
            break;
        }
    }
    Ok(())
}

impl Drop for CommandSlot {
    fn drop(&mut self) {
        if let Some(id) = self.0 {
            running().remove(&id);
        }
    }
}

fn not_running() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "no command with this id is running")
}

/// The PID namespace of the command `exec_id`. Fails with `NotFound` unless its first process is running: one that has ended stays in the table while something holds its output open.
pub(crate) fn pid_namespace(exec_id: GuestExecId) -> io::Result<PidNamespace> {
    // Held until the namespace is open, so that the process cannot be reaped in between.
    let running = running();
    let number = running.get(&exec_id).copied().flatten().ok_or_else(not_running)?;
    let pid = i32::try_from(number).ok().and_then(Pid::from_raw).ok_or_else(not_running)?;
    if has_ended(pid, WaitIdOptions::NOHANG)? && number == 0 {
        return Err(not_running());
    }
    PidNamespace::of(number)
}

/// Send `signal` to the first process of the command `exec_id`, or to its whole process group if `all` is set.
pub(crate) fn signal(exec_id: GuestExecId, signal: u32, all: bool) -> io::Result<()> {
    // Held while the signal is sent, so that the process cannot be reaped in between.
    let running = running();
    let pid = running.get(&exec_id).copied().flatten().ok_or_else(not_running)?;
    fabric_linux_ffi::process_state::send_signal(pid, all, signal)
}
