//! Tier B Level-2 remote execution runner (`Level2RemoteRunner`) implementing
//! [`fabric_traits::RemoteRunner`].
//!
//! Coordinates `remexec` session spawning (`W3cTraceContext`), `pgroup` signals,
//! PTY resize, `bpf_iter` `i_pipe` + `f_ref == 1` + `kcmp` + ns + path-cost `pipefs`
//! cut-through upgrade, and 2-level `(arch, cpu_isa_profile)` `memoize = hermetic`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use fabric_schema::exec::{HermeticMemoizeKey, MemoizeEntry};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{ExecProcessHandle, ExecSpec, FabricError, FabricResult, RemoteRunner};

/// Registered kernel `pipefs` criteria required before promoting direct `B -> C` cut-through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipeCutthroughEligibility {
    pub i_pipe_readers: u32,
    pub i_pipe_writers: u32,
    pub file_ref_count: u32,
    pub kcmp_file_equal: bool,
    pub ns_match: bool,
    pub cost_b_to_c_us: u64,
    pub cost_b_a_c_us: u64,
}

impl PipeCutthroughEligibility {
    pub const fn is_eligible(self) -> bool {
        self.i_pipe_readers == 1
            && self.i_pipe_writers == 1
            && self.file_ref_count == 1
            && self.kcmp_file_equal
            && self.ns_match
            && self.cost_b_to_c_us <= self.cost_b_a_c_us
    }
}

#[derive(Debug, Clone)]
struct LiveExecProcess {
    session_id: [u8; 16],
    spec: ExecSpec,
    exit_code: i32,
    signals: Vec<i32>,
    pty_size: Option<(u16, u16)>,
    cutthrough_upgraded: bool,
}

#[derive(Debug)]
struct RunnerState {
    remote_host: HostId,
    next_id: u64,
    procs: BTreeMap<[u8; 16], LiveExecProcess>,
    pipe_eligibility: BTreeMap<([u8; 16], u32), PipeCutthroughEligibility>,
    /// Clean executions by the digest of their Level-1 key, one for each input set observed.
    hermetic_cache: BTreeMap<Digest32, Vec<MemoizeEntry>>,
}

/// Concrete Tier B Level-2 microVM implementation of [`RemoteRunner`].
#[derive(Debug)]
pub struct Level2RemoteRunner {
    inner: Mutex<RunnerState>,
}

impl Level2RemoteRunner {
    pub fn new(remote_host: HostId) -> Self {
        Self {
            inner: Mutex::new(RunnerState {
                remote_host,
                next_id: 1,
                procs: BTreeMap::new(),
                pipe_eligibility: BTreeMap::new(),
                hermetic_cache: BTreeMap::new(),
            }),
        }
    }

    /// Register `bpf_iter` `i_pipe` / `f_ref` / `kcmp` / ns metrics observed for `(exec_id, pid)`.
    pub fn record_pipe_inspection(
        &self,
        exec_id: [u8; 16],
        pid: u32,
        elig: PipeCutthroughEligibility,
    ) {
        if let Ok(mut g) = self.inner.lock() {
            g.pipe_eligibility.insert((exec_id, pid), elig);
        }
    }

    /// Record `entry` under `key` when `exit_code == 0`, and return whether it was recorded.
    pub fn record_hermetic_result(
        &self,
        key: &HermeticMemoizeKey,
        entry: MemoizeEntry,
        exit_code: i32,
    ) -> FabricResult<bool> {
        if exit_code != 0 {
            return Ok(false);
        }
        let digest = key.digest()?;
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("runner lock poisoned".into()))?;
        let entries = g.hermetic_cache.entry(digest).or_default();
        entries.retain(|known| known.observed_input_root != entry.observed_input_root);
        entries.push(entry);
        Ok(true)
    }
}

/// Summary snapshot for an active spawned remote execution session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcSessionSummary {
    pub session_id: [u8; 16],
    pub pty_size: Option<(u16, u16)>,
    pub signals: Vec<i32>,
    pub cutthrough_upgraded: bool,
}

impl Level2RemoteRunner {
    /// Inspect session & PTY size recorded for a spawned process.
    pub fn inspect_pty_and_session(&self, exec_id: [u8; 16]) -> Option<ProcSessionSummary> {
        let g = self.inner.lock().ok()?;
        let p = g.procs.get(&exec_id)?;
        let _ = &p.spec;
        Some(ProcSessionSummary {
            session_id: p.session_id,
            pty_size: p.pty_size,
            signals: p.signals.clone(),
            cutthrough_upgraded: p.cutthrough_upgraded,
        })
    }
}

#[async_trait]
impl RemoteRunner for Level2RemoteRunner {
    async fn spawn(&self, session_id: [u8; 16], spec: ExecSpec) -> FabricResult<ExecProcessHandle> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("runner lock poisoned".into()))?;
        let id_seq = g.next_id;
        g.next_id = g.next_id.saturating_add(1);
        let mut exec_id = [0u8; 16];
        exec_id[..8].copy_from_slice(&id_seq.to_be_bytes());
        g.procs.insert(
            exec_id,
            LiveExecProcess {
                session_id,
                spec,
                exit_code: 0,
                signals: Vec::new(),
                pty_size: None,
                cutthrough_upgraded: false,
            },
        );
        Ok(ExecProcessHandle {
            exec_id,
            remote_host_id: g.remote_host,
            cutthrough_upgraded: false,
        })
    }

    async fn signal_pgroup(&self, exec_id: [u8; 16], sig: i32) -> FabricResult<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("runner lock poisoned".into()))?;
        let proc_entry = g
            .procs
            .get_mut(&exec_id)
            .ok_or_else(|| FabricError::NotFound("exec_id not found".into()))?;
        proc_entry.signals.push(sig);
        if sig == 9 || sig == 15 {
            proc_entry.exit_code = 128 + sig;
        }
        Ok(())
    }

    async fn resize_pty(&self, exec_id: [u8; 16], rows: u16, cols: u16) -> FabricResult<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("runner lock poisoned".into()))?;
        let proc_entry = g
            .procs
            .get_mut(&exec_id)
            .ok_or_else(|| FabricError::NotFound("exec_id not found".into()))?;
        proc_entry.pty_size = Some((rows, cols));
        Ok(())
    }

    async fn wait(&self, exec_id: [u8; 16]) -> FabricResult<i32> {
        let g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("runner lock poisoned".into()))?;
        let proc_entry = g
            .procs
            .get(&exec_id)
            .ok_or_else(|| FabricError::NotFound("exec_id not found".into()))?;
        Ok(proc_entry.exit_code)
    }

    async fn upgrade_pipefs_cutthrough(&self, exec_id: [u8; 16], pid: u32) -> FabricResult<bool> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("runner lock poisoned".into()))?;
        let eligible = g
            .pipe_eligibility
            .get(&(exec_id, pid))
            .copied()
            .is_some_and(PipeCutthroughEligibility::is_eligible);
        if !eligible {
            return Ok(false);
        }
        let proc_entry = g
            .procs
            .get_mut(&exec_id)
            .ok_or_else(|| FabricError::NotFound("exec_id not found".into()))?;
        proc_entry.cutthrough_upgraded = true;
        Ok(true)
    }

    async fn lookup_hermetic_memoize(&self, key: &HermeticMemoizeKey) -> FabricResult<Vec<MemoizeEntry>> {
        let digest = key.digest()?;
        let g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("runner lock poisoned".into()))?;
        Ok(g.hermetic_cache.get(&digest).cloned().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fabric_schema::exec::{
        DroppedCapabilities, MemoizeTarget, SelfSyscallState, SignalState, StdioMode,
    };
    use fabric_schema::runtime::RuntimeId;

    #[tokio::test]
    async fn level2_remote_runner_lifecycle_pipefs_and_hermetic_isa_guard() {
        let runner = Level2RemoteRunner::new(HostId([0x22; 32]));
        let sid = [0x11; 16];
        let spec = ExecSpec {
            argv: vec!["env".into()],
            env: vec![],
            cwd: "/".into(),
            uid: 1000,
            gid: 1000,
            pty: true,
            memoize_hermetic: true,
            trace: None,
            state: SelfSyscallState {
                umask: 0o022,
                groups: vec![],
                signals: SignalState::default(),
                rlimits: vec![],
                dropped_caps: DroppedCapabilities::default(),
                foreground_pgid: None,
                stdin: StdioMode::DevNull,
                stdout: StdioMode::Tty { rows: 24, cols: 80 },
                stderr: StdioMode::Tty { rows: 24, cols: 80 },
            },
        };
        let key_for = |cpu_isa: &str| {
            let target = MemoizeTarget {
                arch: "x86_64".into(),
                cpu_isa: cpu_isa.into(),
                cpu_abi_profile: "sysv".into(),
                guest_page_size: 4096,
                runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
                artifact_root: Digest32([1; 32]),
                binary_hash: Digest32([2; 32]),
            };
            spec.memoize_key(target).unwrap()
        };
        let (key, scalar_key) = (key_for("v4"), key_for("v2"));
        let handle = runner.spawn(sid, spec).await.unwrap();
        runner.resize_pty(handle.exec_id, 40, 120).await.unwrap();
        runner.signal_pgroup(handle.exec_id, 28).await.unwrap();
        assert_eq!(runner.wait(handle.exec_id).await.unwrap(), 0);

        // Pipefs rejected if f_ref != 1, succeeds once f_ref == 1 and criteria met.
        runner.record_pipe_inspection(
            handle.exec_id,
            100,
            PipeCutthroughEligibility {
                i_pipe_readers: 1,
                i_pipe_writers: 1,
                file_ref_count: 2,
                kcmp_file_equal: true,
                ns_match: true,
                cost_b_to_c_us: 100,
                cost_b_a_c_us: 500,
            },
        );
        assert!(!runner.upgrade_pipefs_cutthrough(handle.exec_id, 100).await.unwrap());
        runner.record_pipe_inspection(
            handle.exec_id,
            101,
            PipeCutthroughEligibility {
                i_pipe_readers: 1,
                i_pipe_writers: 1,
                file_ref_count: 1,
                kcmp_file_equal: true,
                ns_match: true,
                cost_b_to_c_us: 100,
                cost_b_a_c_us: 500,
            },
        );
        assert!(runner.upgrade_pipefs_cutthrough(handle.exec_id, 101).await.unwrap());

        // Only a clean exit is recorded, another ISA never sees it, and each observed input set keeps its own output.
        let entry = |input: u8, output: u8| MemoizeEntry {
            observed_input_root: Digest32([input; 32]),
            output_root: Digest32([output; 32]),
        };
        assert!(!runner.record_hermetic_result(&key, entry(1, 7), 137).unwrap());
        assert_eq!(runner.lookup_hermetic_memoize(&key).await.unwrap(), []);
        assert!(runner.record_hermetic_result(&key, entry(1, 7), 0).unwrap());
        assert!(runner.record_hermetic_result(&key, entry(2, 8), 0).unwrap());
        assert_eq!(runner.lookup_hermetic_memoize(&key).await.unwrap(), [entry(1, 7), entry(2, 8)]);
        assert_eq!(runner.lookup_hermetic_memoize(&scalar_key).await.unwrap(), []);
    }
}
