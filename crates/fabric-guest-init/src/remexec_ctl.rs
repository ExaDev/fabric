//! Decides for each command of a guest whether it goes to a peer. The preload library asks over `/run/fabric/remexec.sock`, and the agent of the exec hook asks directly, so both count the same commands.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use remexec::placement::{
    ClusterHeadroom, ExecDemand, HeadroomPolicy, PeerHeadroom, PlacementPolicy, parse_pressure_bp,
};

pub const REMEXEC_CTL_SOCK: &str = "/run/fabric/remexec.sock";
pub const REMEXEC_STATS_PATH: &str = "/run/fabric/remexec-stats.json";
pub const CLUSTER_HEADROOM_PATH: &str = "/run/fabric/cluster-headroom.json";

/// `some avg10` of `/proc/pressure/<resource>` in basis points, and 0 on a kernel that does not measure it.
pub(crate) fn pressure_bp(resource: &str) -> u32 {
    let measured = fs::read_to_string(Path::new("/proc/pressure").join(resource));
    measured.ok().as_deref().and_then(parse_pressure_bp).unwrap_or(0)
}

/// The commands that run in this guest, and what it knows of the peers.
#[derive(Debug, Default)]
pub struct Controller {
    policy: PlacementPolicy,
    headroom: Mutex<Option<ClusterHeadroom>>,
    /// Processes that were told to run here. Those that have ended are removed before each decision.
    active: Mutex<BTreeSet<u32>>,
    local_count: AtomicU64,
    offload_count: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Controller {
    pub fn new(policy: PlacementPolicy) -> Self {
        Self { policy, ..Self::default() }
    }

    /// With the policy that `FABRIC_REMEXEC_PREFER_PEERS` and `FABRIC_REMEXEC_HEAVY_CMDS` describe.
    pub fn from_env() -> Self {
        let prefer_peers = std::env::var("FABRIC_REMEXEC_PREFER_PEERS")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let parallel = std::env::var("FABRIC_REMEXEC_HEAVY_CMDS").unwrap_or_default();
        Self::new(PlacementPolicy {
            headroom: if prefer_peers { HeadroomPolicy::PreferPeer } else { HeadroomPolicy::default() },
            parallel_programs: parallel
                .split([',', ':', ' '])
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect(),
        })
    }

    /// What the host last said of the cluster. Until then no command goes to a peer unless it is forced to.
    pub fn set_headroom(&self, headroom: ClusterHeadroom) {
        *lock(&self.headroom) = Some(headroom);
    }

    /// Whether `program` is one of those that go to a larger peer for its processors. None of them talks to a terminal.
    pub fn is_parallel(&self, program: &str) -> bool {
        // Alone in an idle guest, only such a program leaves for any peer there is.
        let policy = PlacementPolicy { headroom: HeadroomPolicy::PreferPeer, ..self.policy.clone() };
        let demand = ExecDemand { program, active: 0, psi_cpu_bp: 0, psi_mem_bp: 0 };
        let some_peer = PeerHeadroom { node_name: String::new(), vcpus: 1, mem_free_bytes: 0 };
        let headroom = ClusterHeadroom {
            local_vcpus: 1,
            local_mem_bytes: 0,
            best_peer: Some(some_peer),
            total_vcpus: 2,
            total_mem_bytes: 0,
        };
        policy.offload(&demand, &headroom).is_some()
    }

    /// Whether the process `pid`, which is about to become `program`, goes to a peer. One that does not counts as a command of this guest until it ends.
    pub fn offload(&self, pid: u32, program: &str, force: bool) -> bool {
        let pressure = [pressure_bp("cpu"), pressure_bp("memory")];
        self.offload_under(pressure, pid, program, force)
    }

    /// [`Self::offload`] with the pressure on the processors and on the memory of this guest.
    pub fn offload_under(
        &self,
        [psi_cpu_bp, psi_mem_bp]: [u32; 2],
        pid: u32,
        program: &str,
        force: bool,
    ) -> bool {
        let mut active = lock(&self.active);
        active.retain(|&other| other != pid && Path::new(&format!("/proc/{other}")).exists());
        let demand = ExecDemand { program, active: active.len(), psi_cpu_bp, psi_mem_bp };
        let offload = force
            || lock(&self.headroom)
                .as_ref()
                .is_some_and(|headroom| self.policy.offload(&demand, headroom).is_some());
        let count = if offload {
            &self.offload_count
        } else {
            active.insert(pid);
            &self.local_count
        };
        count.fetch_add(1, Ordering::Relaxed);
        let stats = serde_json::json!({
            "local_count": self.local_count.load(Ordering::Relaxed),
            "offload_count": self.offload_count.load(Ordering::Relaxed),
            "active_pids": active.len(),
            "psi_cpu_bp": psi_cpu_bp,
            "psi_mem_bp": psi_mem_bp,
            "last_cmd": program,
            "last_action": if offload { "OFFLOAD" } else { "LOCAL" },
        });
        // Only for whoever looks at the guest.
        let _ = fs::write(REMEXEC_STATS_PATH, format!("{stats}\n"));
        offload
    }
}

/// Answer the questions of the preload library on [`REMEXEC_CTL_SOCK`]: a line with the process, the name of its program and `1` to force it, answered by `OFFLOAD` or `LOCAL`.
pub fn spawn_remexec_listener(controller: Arc<Controller>) {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    fn answer(controller: &Controller, mut stream: UnixStream) -> std::io::Result<()> {
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line)?;
        let mut parts = line.split_whitespace();
        let Some(pid) = parts.next().and_then(|pid| pid.parse().ok()) else {
            return Ok(());
        };
        let program = parts.next().unwrap_or("");
        let force = parts.next() == Some("1");
        let offload = controller.offload(pid, program, force);
        stream.write_all(if offload { b"OFFLOAD\n" } else { b"LOCAL\n" })
    }

    std::thread::spawn(move || {
        let _ = fs::create_dir_all("/run/fabric");
        let _ = fs::remove_file(REMEXEC_CTL_SOCK);
        let Ok(listener) = UnixListener::bind(REMEXEC_CTL_SOCK) else {
            return;
        };
        let _ = fs::set_permissions(REMEXEC_CTL_SOCK, fs::Permissions::from_mode(0o666));
        for stream in listener.incoming().flatten() {
            let controller = Arc::clone(&controller);
            // A command that has gone does not wait for its answer.
            std::thread::spawn(move || answer(&controller, stream));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_peer(policy: PlacementPolicy, vcpus: u32) -> Controller {
        let controller = Controller::new(policy);
        controller.set_headroom(ClusterHeadroom {
            local_vcpus: 4,
            local_mem_bytes: 1 << 33,
            best_peer: Some(PeerHeadroom { node_name: "peer".into(), vcpus, mem_free_bytes: 1 << 33 }),
            total_vcpus: 4 + vcpus,
            total_mem_bytes: 1 << 34,
        });
        controller
    }

    /// A process that lives as long as the test.
    fn this() -> u32 {
        std::process::id()
    }

    #[test]
    fn a_command_goes_to_a_peer_for_a_reason() {
        const IDLE: [u32; 2] = [0, 0];
        let equal = with_peer(PlacementPolicy::default(), 4);
        assert!(!equal.offload_under(IDLE, this(), "cargo", false));
        assert!(equal.offload_under([1_000, 0], this(), "ls", false));
        assert!(equal.offload_under([0, 1_500], this(), "ls", false));
        assert!(equal.offload_under(IDLE, this(), "ls", true));

        let larger = with_peer(PlacementPolicy::default(), 8);
        assert!(larger.offload_under(IDLE, this(), "cargo", false));
        assert!(!larger.offload_under(IDLE, this(), "ls", false));

        let alone = Controller::default();
        assert!(!alone.offload_under([5_000, 5_000], this(), "cargo", false), "there is no peer");
        assert!(alone.offload_under(IDLE, this(), "ls", true));
    }

    #[test]
    fn a_parallel_program_is_known_by_its_name() {
        let controller = Controller::new(PlacementPolicy {
            headroom: HeadroomPolicy::LocalOnly,
            parallel_programs: vec!["bazel".into()],
        });
        for (program, parallel) in [("/usr/bin/cargo", true), ("bazel", true), ("vim", false)] {
            assert_eq!(controller.is_parallel(program), parallel, "{program}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_second_command_goes_to_a_peer_while_the_first_one_runs() {
        let controller = with_peer(PlacementPolicy::default(), 4);
        let mut first = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        assert!(!controller.offload_under([0, 0], first.id(), "sleep", false));
        assert!(!controller.offload_under([0, 0], first.id(), "sleep", false), "it is not a second one");
        assert!(controller.offload_under([0, 0], this(), "ls", false));
        first.kill().unwrap();
        first.wait().unwrap();
        assert!(!controller.offload_under([0, 0], this(), "ls", false));
    }
}
