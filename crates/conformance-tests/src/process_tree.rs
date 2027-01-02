//! A process under test, with everything that it starts.

use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process_group, test_kill_process_group};

/// How often to look whether the processes are gone after they were killed, and how long to wait in between.
const TRIES: u32 = 100;
const PAUSE: Duration = Duration::from_millis(100);

/// A process and those that it started, all of which end when this is dropped. A daemon that is killed leaves its microVMs running, and they would slow down whatever this host does next.
#[derive(Debug)]
pub struct ProcessTree(Child);

impl ProcessTree {
    /// Start `command` in a process group of its own.
    ///
    /// # Panics
    ///
    /// When it does not start.
    pub fn spawn(command: &mut Command) -> Self {
        Self(command.process_group(0).spawn().unwrap_or_else(|error| panic!("start {command:?}: {error}")))
    }

    /// The id of the first process.
    pub fn id(&self) -> u32 {
        self.0.id()
    }

    /// Kill the first process alone, as a crash does. What it started goes on.
    ///
    /// # Panics
    ///
    /// When it cannot be killed.
    pub fn crash(&mut self) {
        self.0.kill().and_then(|()| self.0.wait()).unwrap_or_else(|error| panic!("kill process {}: {error}", self.id()));
    }
}

impl Drop for ProcessTree {
    fn drop(&mut self) {
        let group = Pid::from_child(&self.0);
        if let Err(error) = kill_process_group(group, Signal::KILL) {
            eprintln!("kill the group {}: {error}", self.id());
        }
        drop(self.0.wait());
        for _ in 0..TRIES {
            if test_kill_process_group(group).is_err() {
                return;
            }
            std::thread::sleep(PAUSE);
        }
        eprintln!("processes of the group {} do not end", self.id());
        assert!(std::thread::panicking(), "a test left processes behind");
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    use super::*;

    fn runs(pid: &str) -> bool {
        Command::new("kill").args(["-0", pid]).stderr(Stdio::null()).status().unwrap().success()
    }

    #[test]
    fn what_a_crashed_process_started_goes_on_until_the_tree_is_dropped() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 600 & echo $!; wait"]).stdout(Stdio::piped());
        let mut tree = ProcessTree::spawn(&mut command);
        let mut started = String::new();
        BufReader::new(tree.0.stdout.take().unwrap()).read_line(&mut started).unwrap();
        let started = started.trim();

        tree.crash();
        assert!(runs(started));
        drop(tree);
        assert!(!runs(started));
    }
}
