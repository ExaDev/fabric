//! Process state a remote `execve` has to reproduce, and the Level-1 key of `memoize = hermetic` (architecture Section 6.8).

use crate::lease::Digest32;
use crate::runtime::RuntimeId;
use crate::SchemaError;
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

/// What a standard descriptor is connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
pub enum StdioMode {
    #[n(0)]
    Closed,
    #[n(1)]
    DevNull,
    /// Regular file. For standard input `content` is the digest of the bytes from the current offset to the end; an output has none.
    #[n(2)]
    RegularFile {
        #[n(0)]
        content: Option<Digest32>,
    },
    /// Live pipe to another process.
    #[n(3)]
    Pipe,
    #[n(4)]
    Tty {
        #[n(0)]
        rows: u16,
        #[n(1)]
        cols: u16,
    },
    /// Output the dispatcher itself collects and can replay.
    #[n(5)]
    Capture,
    /// Socket, character device or any other descriptor.
    #[n(6)]
    Other,
}

/// Signal state that survives `execve`: handlers are reset, so only ignored signals are kept. Bit `n - 1` stands for signal `n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct SignalState {
    #[n(1)]
    pub blocked: u64,
    #[n(2)]
    pub ignored: u64,
}

/// One `getrlimit` result; `u64::MAX` stands for unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct ResourceLimit {
    /// Linux `RLIMIT_*` number.
    #[n(1)]
    pub resource: u32,
    #[n(2)]
    pub soft: u64,
    #[n(3)]
    pub hard: u64,
}

/// Capabilities absent from each set, as masks over the capabilities the kernel knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct DroppedCapabilities {
    #[n(1)]
    pub bounding: u64,
    #[n(2)]
    pub inheritable: u64,
    #[n(3)]
    pub ambient: u64,
}

/// State a process reads about itself through system calls, captured where it was started and restored where it runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct SelfSyscallState {
    #[n(1)]
    pub umask: u32,
    /// Supplementary groups.
    #[n(2)]
    pub groups: Vec<u32>,
    #[n(3)]
    pub signals: SignalState,
    #[n(4)]
    pub rlimits: Vec<ResourceLimit>,
    #[n(5)]
    pub dropped_caps: DroppedCapabilities,
    /// Foreground process group of the controlling terminal, when there is one.
    #[n(6)]
    pub foreground_pgid: Option<i32>,
    #[n(7)]
    pub stdin: StdioMode,
    #[n(8)]
    pub stdout: StdioMode,
    #[n(9)]
    pub stderr: StdioMode,
}

/// What a guest command starts with besides its arguments, environment, working directory and standard streams.
///
/// The default is a command of the guest agent itself: root, no supplementary groups, the usual umask, nothing limited, ignored, blocked or dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct ProcessAttributes {
    #[n(1)]
    pub uid: u32,
    #[n(2)]
    pub gid: u32,
    /// Supplementary groups, replacing those of the guest agent.
    #[n(3)]
    pub groups: Vec<u32>,
    #[n(4)]
    pub umask: u32,
    #[n(5)]
    pub signals: SignalState,
    /// Limits to change; a resource not listed keeps the limit of the guest agent.
    #[n(6)]
    pub rlimits: Vec<ResourceLimit>,
    /// Capabilities to remove from what the guest agent has. A capability absent from these masks is never added, so a user other than root has none unless a program file grants them.
    #[n(7)]
    pub dropped_caps: DroppedCapabilities,
}

impl Default for ProcessAttributes {
    fn default() -> Self {
        Self {
            uid: 0,
            gid: 0,
            groups: Vec::new(),
            umask: 0o022,
            signals: SignalState::default(),
            rlimits: Vec::new(),
            dropped_caps: DroppedCapabilities::default(),
        }
    }
}

impl ProcessAttributes {
    /// Number of `RLIMIT_*` resources Linux has.
    const RLIMIT_COUNT: u32 = 16;
    /// `SIGKILL` and `SIGSTOP`, which no process can block or ignore.
    const UNSTOPPABLE_SIGNALS: u64 = (1 << (9 - 1)) | (1 << (19 - 1));

    /// Check for values Linux would refuse or, worse, take for something else.
    ///
    /// Fails with [`SchemaError::InvalidProcessAttributes`].
    pub fn validate(&self) -> Result<(), SchemaError> {
        let invalid = |reason: String| Err(SchemaError::InvalidProcessAttributes(reason));
        // To `setresuid` and `setresgid` this value means "leave unchanged", which would leave the command with the identity of the guest agent.
        if self.uid == u32::MAX || self.gid == u32::MAX || self.groups.contains(&u32::MAX) {
            return invalid(format!("{} is not a user or group id", u32::MAX));
        }
        if self.umask > 0o777 {
            return invalid(format!("{:#o} is not a umask", self.umask));
        }
        if (self.signals.blocked | self.signals.ignored) & Self::UNSTOPPABLE_SIGNALS != 0 {
            return invalid("SIGKILL and SIGSTOP can be neither blocked nor ignored".into());
        }
        for (index, limit) in self.rlimits.iter().enumerate() {
            if limit.resource >= Self::RLIMIT_COUNT {
                return invalid(format!("{} is not a resource with a limit", limit.resource));
            }
            if limit.soft > limit.hard {
                return invalid(format!(
                    "the soft limit {} of resource {} is over its hard limit {}",
                    limit.soft, limit.resource, limit.hard
                ));
            }
            if self.rlimits[..index].iter().any(|earlier| earlier.resource == limit.resource) {
                return invalid(format!("resource {} has two limits", limit.resource));
            }
        }
        Ok(())
    }
}

/// Standard input a memoized process may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
pub enum MemoizeStdin {
    #[n(0)]
    Closed,
    #[n(1)]
    DevNull,
    #[n(2)]
    RegularFile(#[n(0)] Digest32),
}

impl MemoizeStdin {
    /// The key form of `mode`, or `None` when its input cannot be known before the process runs.
    pub const fn from_stdio(mode: StdioMode) -> Option<Self> {
        match mode {
            StdioMode::Closed => Some(Self::Closed),
            StdioMode::DevNull => Some(Self::DevNull),
            StdioMode::RegularFile { content: Some(content) } => Some(Self::RegularFile(content)),
            StdioMode::RegularFile { content: None }
            | StdioMode::Pipe
            | StdioMode::Tty { .. }
            | StdioMode::Capture
            | StdioMode::Other => None,
        }
    }
}

/// Standard output or error a memoized process may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
pub enum MemoizeOutput {
    #[n(0)]
    Closed,
    #[n(1)]
    DevNull,
    #[n(2)]
    Capture,
    /// The window size is part of the key because programs lay out their output by it.
    #[n(3)]
    Tty {
        #[n(0)]
        rows: u16,
        #[n(1)]
        cols: u16,
    },
}

impl MemoizeOutput {
    /// The key form of `mode`, or `None` for a pipe, a redirection to a regular file or any other descriptor. Replaying those would stall a pipeline, or confuse two runs that differ only in the file they write to.
    pub const fn from_stdio(mode: StdioMode) -> Option<Self> {
        match mode {
            StdioMode::Closed => Some(Self::Closed),
            StdioMode::DevNull => Some(Self::DevNull),
            StdioMode::Capture => Some(Self::Capture),
            StdioMode::Tty { rows, cols } => Some(Self::Tty { rows, cols }),
            StdioMode::RegularFile { .. } | StdioMode::Pipe | StdioMode::Other => None,
        }
    }
}

/// Machine and program half of the Level-1 key: what runs, and on which kind of host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MemoizeTarget {
    #[n(1)]
    pub arch: String,
    #[n(2)]
    pub cpu_isa: String,
    #[n(3)]
    pub cpu_abi_profile: String,
    /// `AT_PAGESZ` in the guest.
    #[n(4)]
    pub guest_page_size: u32,
    #[n(5)]
    pub runtime_id: RuntimeId,
    #[n(6)]
    pub artifact_root: Digest32,
    #[n(7)]
    pub binary_hash: Digest32,
}

/// Level-1 descriptor of a hermetic execution.
///
/// Two executions with the same descriptor may still read different files, so a match only finds candidates: see `MemoizeEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct HermeticMemoizeKey {
    #[n(1)]
    pub target: MemoizeTarget,
    #[n(2)]
    pub argv: Vec<String>,
    /// Environment without the variables that differ on every invocation. Variables are compared by name; repeated names keep their order, since `getenv` returns the first.
    #[n(3)]
    pub filtered_env: Vec<(String, String)>,
    #[n(4)]
    pub cwd: String,
    #[n(5)]
    pub umask: u32,
    #[n(6)]
    pub uid: u32,
    #[n(7)]
    pub gid: u32,
    /// Supplementary groups, compared as a set.
    #[n(8)]
    pub groups: Vec<u32>,
    #[n(9)]
    pub stdin: MemoizeStdin,
    #[n(10)]
    pub stdout: MemoizeOutput,
    #[n(11)]
    pub stderr: MemoizeOutput,
}

impl HermeticMemoizeKey {
    const DIGEST_DOMAIN: &'static [u8] = b"fabric/hermetic-memoize/level-1/v1";

    /// Domain-separated digest of the canonical encoding, equal for keys that differ only in the order of variables or groups.
    pub fn digest(&self) -> Result<Digest32, SchemaError> {
        let mut key = Self { umask: 0, ..self.clone() };
        key.filtered_env.sort_by(|(a, _), (b, _)| a.cmp(b));
        key.groups.sort_unstable();
        key.groups.dedup();
        let cbor = minicbor::to_vec(&key).map_err(|e| SchemaError::CborEncode(e.to_string()))?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(Self::DIGEST_DOMAIN);
        hasher.update(&cbor);
        Ok(Digest32(*hasher.finalize().as_bytes()))
    }
}

/// Recorded execution found by a Level-1 key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MemoizeEntry {
    /// Root of the files and absent paths the execution observed. The output may be used only after the caller has found the same root in its own inputs.
    #[n(1)]
    pub observed_input_root: Digest32,
    #[n(2)]
    pub output_root: Digest32,
}
