//! In-guest `remexec` depth-1 offload controller listening on `/run/fabric/remexec.sock`.
//!
//! Tracks active depth-1 local PIDs (auto-pruned via `/proc/<pid>`) and reads `/proc/pressure/*`
//! so the 2nd+ concurrent or PSI-pressured depth-1 command transparently offloads to warm peers.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const REMEXEC_CTL_SOCK: &str = "/run/fabric/remexec.sock";
pub const REMEXEC_STATS_PATH: &str = "/run/fabric/remexec-stats.json";
pub const CLUSTER_HEADROOM_PATH: &str = "/run/fabric/cluster-headroom.json";
pub const PSI_OFFLOAD_THRESHOLD_BP: u32 = 1000; // 10.00% some avg10

/// Return `true` for CPU/RAM-heavy single commands eligible for placement onto a larger idle
/// same-architecture peer even when `active_count == 0` (`M22-5`).
pub fn is_heavy_single_command(cmd: &str) -> bool {
    let base = cmd.rsplit('/').next().unwrap_or(cmd);
    if matches!(
        base,
        "cargo"
            | "rustc"
            | "cc"
            | "clang"
            | "clang++"
            | "gcc"
            | "g++"
            | "c++"
            | "ld"
            | "lld"
            | "ld.lld"
            | "mold"
            | "cmake"
            | "ninja"
            | "make"
            | "ffmpeg"
            | "llama-cli"
            | "llama-server"
            | "pytest"
    ) {
        return true;
    }
    if let Ok(extra) = std::env::var("FABRIC_REMEXEC_HEAVY_CMDS") {
        return extra
            .split([',', ':', ' '])
            .any(|tok| !tok.is_empty() && tok == base);
    }
    false
}

/// Extended depth-1 offload decision factoring in heavy single commands and live cluster headroom.
#[allow(clippy::too_many_arguments)]
pub fn decide_offload_with_headroom(
    active_count: usize,
    psi_cpu_bp: u32,
    psi_mem_bp: u32,
    force: bool,
    cmd: &str,
    local_vcpus: u32,
    best_peer_vcpus: u32,
    prefer_peers: bool,
) -> bool {
    if force
        || active_count >= 1
        || psi_cpu_bp >= PSI_OFFLOAD_THRESHOLD_BP
        || psi_mem_bp >= PSI_OFFLOAD_THRESHOLD_BP
    {
        return true;
    }
    if is_heavy_single_command(cmd)
        && (prefer_peers
            || (local_vcpus > 0 && best_peer_vcpus >= local_vcpus.saturating_mul(2)))
    {
        return true;
    }
    false
}

fn read_cluster_headroom() -> (u32, u32) {
    let Ok(raw) = fs::read_to_string(CLUSTER_HEADROOM_PATH) else {
        return (0, 0);
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (0, 0);
    };
    let lv = val
        .get("local_vcpus")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let pv = val
        .get("best_peer_vcpus")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    (lv, pv)
}

/// Parse `some avg10=12.34 ...` from Linux `/proc/pressure/{cpu,memory}` into basis points (`1234`).
pub fn parse_psi_some_avg10_bp(contents: &str) -> u32 {
    for line in contents.lines() {
        if let Some(rest) = line.trim().strip_prefix("some ") {
            for tok in rest.split_whitespace() {
                if let Some(val) = tok.strip_prefix("avg10=") {
                    if let Ok(f) = val.parse::<f64>() {
                        return (f.clamp(0.0, 100.0) * 100.0).round() as u32;
                    }
                }
            }
        }
    }
    0
}

/// Decision state machine for depth-1 `execve` offloading.
pub fn decide_offload(active_count: usize, psi_cpu_bp: u32, psi_mem_bp: u32, force: bool) -> bool {
    decide_offload_with_headroom(active_count, psi_cpu_bp, psi_mem_bp, force, "", 0, 0, false)
}

#[derive(Default)]
struct CtlState {
    active_pids: BTreeSet<u32>,
    local_count: AtomicU64,
    offload_count: AtomicU64,
}

fn prune_dead_pids(pids: &mut BTreeSet<u32>) {
    pids.retain(|pid| Path::new(&format!("/proc/{pid}")).exists());
}

fn read_psi_file(path: &str) -> u32 {
    fs::read_to_string(path)
        .map(|s| parse_psi_some_avg10_bp(&s))
        .unwrap_or(0)
}

fn write_stats(state: &CtlState, psi_cpu_bp: u32, psi_mem_bp: u32, last_cmd: &str, last_action: &str) {
    let json = serde_json::json!({
        "local_count": state.local_count.load(Ordering::Relaxed),
        "offload_count": state.offload_count.load(Ordering::Relaxed),
        "active_pids": state.active_pids.len(),
        "psi_cpu_bp": psi_cpu_bp,
        "psi_mem_bp": psi_mem_bp,
        "last_cmd": last_cmd,
        "last_action": last_action,
    });
    let _ = fs::create_dir_all("/run/fabric");
    let _ = fs::write(REMEXEC_STATS_PATH, format!("{json}\n"));
}

/// Spawn the `/run/fabric/remexec.sock` Unix listener serving `OFFLOAD` / `LOCAL` decisions.
pub fn spawn_remexec_listener() {
    #[cfg(unix)]
    std::thread::spawn(|| {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let _ = fs::create_dir_all("/run/fabric");
        let _ = fs::remove_file(REMEXEC_CTL_SOCK);
        let Ok(listener) = UnixListener::bind(REMEXEC_CTL_SOCK) else {
            return;
        };
        let _ = fs::set_permissions(REMEXEC_CTL_SOCK, fs::Permissions::from_mode(0o666));
        let state = Arc::new(Mutex::new(CtlState::default()));
        if let Ok(g) = state.lock() {
            write_stats(&g, 0, 0, "", "ready");
        }
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else {
                continue;
            };
            let st = Arc::clone(&state);
            std::thread::spawn(move || {
                let mut line = String::new();
                let mut reader = BufReader::new(match stream.try_clone() {
                    Ok(c) => c,
                    Err(_) => return,
                });
                if reader.read_line(&mut line).is_err() {
                    return;
                }
                let mut parts = line.split_whitespace();
                let pid = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                let cmd = parts.next().unwrap_or("");
                let force = parts.next() == Some("1");
                let psi_cpu = read_psi_file("/proc/pressure/cpu");
                let psi_mem = read_psi_file("/proc/pressure/memory");
                let (local_vcpus, best_peer_vcpus) = read_cluster_headroom();
                let prefer_peers = std::env::var("FABRIC_REMEXEC_PREFER_PEERS")
                    .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

                let offload = if let Ok(mut g) = st.lock() {
                    prune_dead_pids(&mut g.active_pids);
                    g.active_pids.remove(&pid);
                    let off = decide_offload_with_headroom(
                        g.active_pids.len(),
                        psi_cpu,
                        psi_mem,
                        force,
                        cmd,
                        local_vcpus,
                        best_peer_vcpus,
                        prefer_peers,
                    );
                    if off {
                        g.offload_count.fetch_add(1, Ordering::Relaxed);
                        write_stats(&g, psi_cpu, psi_mem, cmd, "OFFLOAD");
                    } else {
                        if pid > 0 {
                            g.active_pids.insert(pid);
                        }
                        g.local_count.fetch_add(1, Ordering::Relaxed);
                        write_stats(&g, psi_cpu, psi_mem, cmd, "LOCAL");
                    }
                    off
                } else {
                    false
                };
                let reply = if offload { b"OFFLOAD\n".as_slice() } else { b"LOCAL\n".as_slice() };
                let _ = stream.write_all(reply);
                let _ = stream.flush();
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_psi_and_enforces_depth1_concurrency_policy() {
        let sample = "some avg10=12.50 avg60=3.10 avg300=1.00 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        assert_eq!(parse_psi_some_avg10_bp(sample), 1250);
        assert!(!decide_offload(0, 0, 0, false));
        assert!(decide_offload(1, 0, 0, false));
        assert!(decide_offload(0, 1000, 0, false));
        assert!(decide_offload(0, 0, 1500, false));
        assert!(decide_offload(0, 0, 0, true));
        assert!(is_heavy_single_command("/usr/bin/cargo"));
        assert!(is_heavy_single_command("ffmpeg"));
        assert!(!is_heavy_single_command("ls"));
        assert!(!decide_offload_with_headroom(0, 0, 0, false, "cargo", 4, 4, false));
        assert!(decide_offload_with_headroom(0, 0, 0, false, "cargo", 4, 8, false));
        assert!(decide_offload_with_headroom(0, 0, 0, false, "cargo", 4, 4, true));
        assert!(!decide_offload_with_headroom(0, 0, 0, false, "echo", 4, 20, true));
    }
}
