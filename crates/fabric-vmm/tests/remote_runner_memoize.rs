//! `Level2RemoteRunner` offers a recorded output only to an execution with the same Level-1 key.

use fabric_schema::exec::{
    HermeticMemoizeKey, MemoizeEntry, MemoizeOutput, MemoizeStdin, MemoizeTarget,
};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::RemoteRunner;
use fabric_vmm::remote_runner::Level2RemoteRunner;

fn key() -> HermeticMemoizeKey {
    HermeticMemoizeKey {
        target: MemoizeTarget {
            arch: "x86_64".into(),
            cpu_isa: "x86-64-v3".into(),
            cpu_abi_profile: "sysv".into(),
            guest_page_size: 4096,
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: Digest32([1; 32]),
            binary_hash: Digest32([2; 32]),
        },
        argv: vec!["cc".into(), "-O2".into()],
        filtered_env: vec![("LANG".into(), "C".into())],
        cwd: "/workspace".into(),
        umask: 0o022,
        uid: 1000,
        gid: 1000,
        groups: vec![10],
        stdin: MemoizeStdin::DevNull,
        stdout: MemoizeOutput::Capture,
        stderr: MemoizeOutput::Capture,
    }
}

/// One key for each field of the tuple, which differs from [`key`] in that field alone.
///
/// The patterns name every field, so a field that is added to the tuple does not compile here until it has a case.
fn keys_that_differ_in_one_field() -> Vec<(&'static str, HermeticMemoizeKey)> {
    let HermeticMemoizeKey {
        target:
            MemoizeTarget {
                arch: _,
                cpu_isa: _,
                cpu_abi_profile: _,
                guest_page_size: _,
                runtime_id: _,
                artifact_root: _,
                binary_hash: _,
            },
        argv: _,
        filtered_env: _,
        cwd: _,
        umask: _,
        uid: _,
        gid: _,
        groups: _,
        stdin: _,
        stdout: _,
        stderr: _,
    } = key();
    type Edit = fn(&mut HermeticMemoizeKey);
    let edits: [(&str, Edit); 17] = [
        ("arch", |k| k.target.arch = "aarch64".into()),
        ("cpu_isa", |k| k.target.cpu_isa = "x86-64-v2".into()),
        ("cpu_abi_profile", |k| k.target.cpu_abi_profile = "musl".into()),
        ("guest_page_size", |k| k.target.guest_page_size = 16384),
        ("runtime_id", |k| k.target.runtime_id = RuntimeId::new(RuntimeId::CORE_VZ).unwrap()),
        ("artifact_root", |k| k.target.artifact_root = Digest32([9; 32])),
        ("binary_hash", |k| k.target.binary_hash = Digest32([9; 32])),
        ("argv", |k| k.argv[1] = "-O3".into()),
        ("filtered_env", |k| k.filtered_env[0].1 = "D".into()),
        ("cwd", |k| k.cwd = "/".into()),
        ("umask", |k| k.umask = 0o077),
        ("uid", |k| k.uid = 1001),
        ("gid", |k| k.gid = 1001),
        ("groups", |k| k.groups.push(20)),
        ("stdin", |k| k.stdin = MemoizeStdin::Closed),
        ("stdout", |k| k.stdout = MemoizeOutput::DevNull),
        ("stderr", |k| k.stderr = MemoizeOutput::DevNull),
    ];
    edits
        .into_iter()
        .map(|(field, edit)| {
            let mut key = key();
            edit(&mut key);
            (field, key)
        })
        .collect()
}

#[tokio::test]
async fn an_output_is_found_only_under_every_field_of_its_key() {
    let runner = Level2RemoteRunner::new(HostId([3; 32]));
    let entry = MemoizeEntry {
        observed_input_root: Digest32([4; 32]),
        output_root: Digest32([5; 32]),
    };
    assert!(runner.record_hermetic_result(&key(), entry, 0).unwrap());

    assert_eq!(runner.lookup_hermetic_memoize(&key()).await.unwrap(), [entry]);
    for (field, other) in keys_that_differ_in_one_field() {
        assert_eq!(
            runner.lookup_hermetic_memoize(&other).await.unwrap(),
            [],
            "an execution with another {field} found the output"
        );
    }
}
