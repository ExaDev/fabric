//! Level-1 memoize key derived from an `ExecSpec` (architecture Section 6.8).

use fabric_schema::exec::{
    DroppedCapabilities, HermeticMemoizeKey, MemoizeStdin, MemoizeTarget, ProcessAttributes,
    ResourceLimit, SelfSyscallState, SignalState, StdioMode,
};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::ExecSpec;
use std::collections::BTreeSet;

fn target() -> MemoizeTarget {
    MemoizeTarget {
        arch: "x86_64".into(),
        cpu_isa: "x86-64-v3".into(),
        cpu_abi_profile: "sysv".into(),
        guest_page_size: 4096,
        runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
        artifact_root: Digest32([1; 32]),
        binary_hash: Digest32([2; 32]),
    }
}

fn spec() -> ExecSpec {
    ExecSpec {
        argv: vec!["cc".into(), "-O2".into()],
        env: vec![("LANG".into(), "C".into()), ("PATH".into(), "/usr/bin".into())],
        cwd: "/workspace".into(),
        uid: 1000,
        gid: 1000,
        pty: false,
        memoize_hermetic: true,
        trace: None,
        state: SelfSyscallState {
            umask: 0o022,
            groups: vec![10, 20],
            signals: SignalState::default(),
            rlimits: Vec::new(),
            dropped_caps: DroppedCapabilities::default(),
            foreground_pgid: None,
            stdin: StdioMode::DevNull,
            stdout: StdioMode::Capture,
            stderr: StdioMode::Capture,
        },
    }
}

fn key() -> HermeticMemoizeKey {
    spec().memoize_key(target()).unwrap()
}

fn digest(key: &HermeticMemoizeKey) -> Digest32 {
    key.digest().unwrap()
}

#[test]
fn every_field_of_the_tuple_changes_the_digest() {
    let spec_edits: [fn(&mut ExecSpec); 11] = [
        |s| s.argv = vec!["cc-O2".into()],
        |s| s.argv = vec!["cc-".into(), "O2".into()],
        |s| s.env[0].1 = "D".into(),
        |s| s.env[0] = ("LAN".into(), "GC".into()),
        |s| s.cwd = "/".into(),
        |s| s.state.umask = 0o077,
        |s| s.uid = 1001,
        |s| s.gid = 1001,
        |s| s.state.groups.push(30),
        |s| s.state.stdin = StdioMode::Closed,
        |s| s.state.stdin = StdioMode::RegularFile { content: Some(Digest32([3; 32])) },
    ];
    // Each of these applied to one stream only, so exchanging stdout and stderr is seen as well.
    let output_modes = [
        StdioMode::Closed,
        StdioMode::DevNull,
        StdioMode::Tty { rows: 24, cols: 80 },
        StdioMode::Tty { rows: 24, cols: 81 },
        StdioMode::Tty { rows: 80, cols: 24 },
    ];
    let target_edits: [fn(&mut MemoizeTarget); 7] = [
        |t| t.arch = "aarch64".into(),
        |t| t.cpu_isa = "x86-64-v2".into(),
        |t| t.cpu_abi_profile = "musl".into(),
        |t| t.guest_page_size = 16384,
        |t| t.runtime_id = RuntimeId::new(RuntimeId::CORE_VZ).unwrap(),
        |t| t.artifact_root = Digest32([9; 32]),
        |t| t.binary_hash = Digest32([9; 32]),
    ];

    let mut digests = vec![digest(&key())];
    for edit in spec_edits {
        let mut spec = spec();
        edit(&mut spec);
        digests.push(digest(&spec.memoize_key(target()).unwrap()));
    }
    for mode in output_modes {
        let mut stdout = spec();
        stdout.state.stdout = mode;
        let mut stderr = spec();
        stderr.state.stderr = mode;
        digests.extend([stdout, stderr].map(|spec| digest(&spec.memoize_key(target()).unwrap())));
    }
    for edit in target_edits {
        let mut target = target();
        edit(&mut target);
        digests.push(digest(&spec().memoize_key(target).unwrap()));
    }
    let distinct: BTreeSet<_> = digests.iter().collect();
    assert_eq!(distinct.len(), digests.len(), "two different executions share a key");
}

#[test]
fn order_and_trace_context_do_not_change_the_digest() {
    let mut reordered = spec();
    reordered.env.reverse();
    reordered.state.groups = vec![20, 10, 20];
    for name in ["TRACEPARENT", "TRACESTATE", "BAGGAGE"] {
        reordered.env.push((name.into(), "per-invocation".into()));
    }
    assert_eq!(digest(&reordered.memoize_key(target()).unwrap()), digest(&key()));

    // `getenv` returns the first of two equal names, so their order is significant.
    let with_paths = |first: &str, second: &str| {
        let mut spec = spec();
        spec.env = vec![("PATH".into(), first.into()), ("PATH".into(), second.into())];
        digest(&spec.memoize_key(target()).unwrap())
    };
    assert_ne!(with_paths("/a", "/b"), with_paths("/b", "/a"));
}

#[test]
fn streams_that_cannot_be_replayed_have_no_key() {
    let file = StdioMode::RegularFile { content: Some(Digest32([3; 32])) };
    let unhashed = StdioMode::RegularFile { content: None };
    let tty = StdioMode::Tty { rows: 24, cols: 80 };
    let keyed = |edit: &dyn Fn(&mut SelfSyscallState)| {
        let mut spec = spec();
        edit(&mut spec.state);
        spec.memoize_key(target()).is_some()
    };
    for mode in [StdioMode::Pipe, StdioMode::Other, unhashed, tty, StdioMode::Capture] {
        assert!(!keyed(&|state| state.stdin = mode), "stdin {mode:?}");
    }
    for mode in [StdioMode::Pipe, StdioMode::Other, unhashed, file] {
        assert!(!keyed(&|state| state.stdout = mode), "stdout {mode:?}");
        assert!(!keyed(&|state| state.stderr = mode), "stderr {mode:?}");
    }
    assert_eq!(MemoizeStdin::from_stdio(file), Some(MemoizeStdin::RegularFile(Digest32([3; 32]))));
}

#[test]
fn process_attributes_carry_the_user_and_every_applied_field_of_the_state() {
    let mut spec = spec();
    spec.gid = 1001;
    spec.state.umask = 0o027;
    spec.state.signals = SignalState { blocked: 1, ignored: 2 };
    spec.state.rlimits = vec![ResourceLimit { resource: 7, soft: 256, hard: 512 }];
    spec.state.dropped_caps = DroppedCapabilities { bounding: 1, inheritable: 2, ambient: 4 };
    assert_eq!(
        spec.process_attributes(),
        ProcessAttributes {
            uid: 1000,
            gid: 1001,
            groups: vec![10, 20],
            umask: 0o027,
            signals: SignalState { blocked: 1, ignored: 2 },
            rlimits: vec![ResourceLimit { resource: 7, soft: 256, hard: 512 }],
            dropped_caps: DroppedCapabilities { bounding: 1, inheritable: 2, ambient: 4 },
        }
    );
}
