//! Commands of the guest agent that are running under a name, and the signals sent to them.

use std::collections::BTreeMap;
use std::io;
use std::process::{Child, ExitStatus};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use fabric_schema::guest_rpc::GuestExecId;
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

    /// Wait for `child` to end, call `drain` to collect the rest of its output, then reap it.
    ///
    /// The child stays a zombie until its slot is given up, so a signal can never reach an unrelated process that was given its number. Until the output is drained, a signal to the group still reaches whatever the command left running.
    pub(crate) fn finish(self, mut child: Child, drain: impl FnOnce()) -> io::Result<ExitStatus> {
        let ended = rustix::io::retry_on_intr(|| {
            waitid(
                WaitId::Pid(Pid::from_child(&child)),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
            )
        });
        drain();
        drop(self);
        ended?;
        child.wait()
    }
}

impl Drop for CommandSlot {
    fn drop(&mut self) {
        if let Some(id) = self.0 {
            running().remove(&id);
        }
    }
}

/// Send `signal` to the first process of the command `exec_id`, or to its whole process group if `all` is set.
pub(crate) fn signal(exec_id: GuestExecId, signal: u32, all: bool) -> io::Result<()> {
    // Held while the signal is sent, so that the process cannot be reaped in between.
    let running = running();
    let pid = running.get(&exec_id).copied().flatten().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "no command with this id is running")
    })?;
    fabric_linux_ffi::process_state::send_signal(pid, all, signal)
}
