//! `memoize = hermetic`: `remexec` finds the run of a command by its inputs, and the trees of its inputs and outputs are in the store of `cascade`.

use std::fs;
use std::path::Path;

use cascade_leasefs::LocalCasLeaseStore;
use ed25519_dalek::SigningKey;
use fabric_schema::clock::LeaseTimingPolicy;
use fabric_schema::exec::{HermeticMemoizeKey, MemoizeEntry, MemoizeOutput, MemoizeStdin, MemoizeTarget};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::CasLeaseStore;
use remexec::memoize::HermeticMemoizeCache;

const RUNNER: HostId = HostId([1; 32]);

fn key(argv: &[&str]) -> HermeticMemoizeKey {
    HermeticMemoizeKey {
        target: MemoizeTarget {
            arch: "x86_64".into(),
            cpu_isa: "baseline".into(),
            cpu_abi_profile: "x86_64-v3".into(),
            guest_page_size: 4096,
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: Digest32([1; 32]),
            binary_hash: Digest32([2; 32]),
        },
        argv: argv.iter().map(ToString::to_string).collect(),
        filtered_env: vec![("LANG".into(), "C".into())],
        cwd: "/workspace".into(),
        umask: 0o022,
        uid: 1000,
        gid: 1000,
        groups: vec![1000],
        stdin: MemoizeStdin::DevNull,
        stdout: MemoizeOutput::Capture,
        stderr: MemoizeOutput::Capture,
    }
}

/// A build that runs only when no run with its inputs is known.
struct Builder<'a> {
    store: &'a LocalCasLeaseStore,
    cache: HermeticMemoizeCache,
    signer: SigningKey,
    runs: usize,
}

impl Builder<'_> {
    /// Build `source` into `output`. The build ends with the status that the file `status` of its source holds.
    async fn build(&mut self, argv: &[&str], source: &Path, output: &Path) -> i32 {
        let inputs = self.store.ingest_tree(source).await.unwrap();
        let known = self.cache.lookup(&key(argv), inputs, &self.signer.verifying_key()).unwrap();
        if let Some(known) = known {
            self.store.materialise_tree(known.output_cas_root, output).await.unwrap();
            return 0;
        }
        self.runs += 1;
        fs::create_dir_all(output).unwrap();
        let object = [b"object of ".to_vec(), fs::read(source.join("main.c")).unwrap()].concat();
        fs::write(output.join("main.o"), object).unwrap();
        let status = fs::read_to_string(source.join("status")).unwrap().parse().unwrap();
        let entry =
            MemoizeEntry { observed_input_root: inputs, output_root: self.store.ingest_tree(output).await.unwrap() };
        let receipt = self.cache.record_clean_exit(&key(argv), entry, status, &self.signer, RUNNER).unwrap();
        assert_eq!(receipt.is_some(), status == 0, "only a clean run is worth a receipt");
        status
    }
}

#[tokio::test]
async fn a_command_runs_once_for_the_same_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalCasLeaseStore::open(dir.path().join("cas"), LeaseTimingPolicy::default()).unwrap();
    let signer = SigningKey::from_bytes(&[1; 32]);
    let mut builder =
        Builder { store: &store, cache: HermeticMemoizeCache::default(), signer, runs: 0 };
    let source = dir.path().join("source");
    fs::create_dir(&source).unwrap();
    let write = |file: &str, text: &str| fs::write(source.join(file), text).unwrap();
    let object = |output: &Path| fs::read_to_string(output.join("main.o")).unwrap();
    write("status", "0");
    write("main.c", "one");
    let [first, again, changed, back, other] =
        ["first", "again", "changed", "back", "other"].map(|output| dir.path().join(output));

    builder.build(&["cc"], &source, &first).await;
    builder.build(&["cc"], &source, &again).await;
    assert_eq!((builder.runs, object(&again)), (1, "object of one".into()));

    write("main.c", "two");
    builder.build(&["cc"], &source, &changed).await;
    assert_eq!((builder.runs, object(&changed)), (2, "object of two".into()));
    write("main.c", "one");
    builder.build(&["cc"], &source, &back).await;
    assert_eq!((builder.runs, object(&back)), (2, "object of one".into()));
    builder.build(&["cc", "-O2"], &source, &other).await;
    assert_eq!(builder.runs, 3);

    // A run that failed says nothing of the next one.
    write("status", "1");
    for runs in [4, 5] {
        assert_eq!(builder.build(&["cc"], &source, &other).await, 1);
        assert_eq!(builder.runs, runs);
    }

    // Nobody who does not hold the key of the runner can put a run into the cache.
    write("status", "0");
    builder.signer = SigningKey::from_bytes(&[2; 32]);
    builder.build(&["cc"], &source, &other).await;
    assert_eq!(builder.runs, 6);
}
