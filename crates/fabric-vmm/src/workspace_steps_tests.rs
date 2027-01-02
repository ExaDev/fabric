use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use super::*;
use crate::guest_owner::OwnerStore;
use crate::workspace_changes::{WorkspaceChange, WorkspaceLog};

/// What a guest can tell of a path. Files that are one have the first of their names.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    mode: u32,
    owner: Option<GuestOwner>,
    modified: (i64, i64),
    content: Vec<u8>,
    first_name: PathBuf,
}

/// Everything in the workspace at `root`.
fn seen(root: &Path) -> BTreeMap<PathBuf, Seen> {
    let mut all = BTreeMap::new();
    let mut first_names = BTreeMap::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(path) = left.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        let name = path.strip_prefix(root).unwrap().to_path_buf();
        let content = if meta.is_dir() {
            let mut names: Vec<_> = fs::read_dir(&path).unwrap().map(|entry| entry.unwrap().path()).collect();
            names.sort();
            left.extend(names.into_iter().rev());
            Vec::new()
        } else if meta.is_symlink() {
            fs::read_link(&path).unwrap().into_os_string().into_encoded_bytes()
        } else if meta.is_file() {
            fs::read(&path).unwrap()
        } else {
            Vec::new()
        };
        let first_name = first_names.entry(meta.ino()).or_insert_with(|| name.clone()).clone();
        let owner = OwnerStore::Recorded.get(&path).unwrap();
        // The mode of a link means nothing, and systems disagree about it.
        let mode = if meta.is_symlink() { 0 } else { meta.mode() };
        let modified = (meta.mtime(), meta.mtime_nsec());
        all.insert(name, Seen { mode, owner, modified, content, first_name });
    }
    all
}

/// A workspace here and its copy.
struct Pair {
    here: tempfile::TempDir,
    there: tempfile::TempDir,
    log: WorkspaceLog,
    reader: WorkspaceReader,
}

impl Pair {
    fn new() -> Self {
        let (here, there) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let reader = WorkspaceReader::open(here.path(), OwnerStore::Recorded).unwrap();
        let log = WorkspaceLog::default();
        log.start();
        Self { here, there, log, reader }
    }

    fn at(&self, name: &str) -> PathBuf {
        self.here.path().join(name)
    }

    fn note(&self, name: &str, change: WorkspaceChange) {
        self.log.note(Path::new(name), change);
    }

    fn made(&self, name: &str) {
        self.note(name, WorkspaceChange::Name);
    }

    fn write(&self, name: &str, content: &[u8]) {
        fs::write(self.at(name), content).unwrap();
        self.made(name);
    }

    /// Read what changed, and apply it twice, as after an epoch of which only the answer was lost.
    fn copy(&mut self) -> Vec<WorkspaceStep> {
        let steps = self.reader.read(self.log.take()).unwrap();
        let sent = minicbor::to_vec(&steps).unwrap();
        let arrived: Vec<WorkspaceStep> = minicbor::decode(&sent).unwrap();
        let writer = WorkspaceWriter::open(self.there.path(), OwnerStore::Recorded).unwrap();
        for _ in 0..2 {
            for step in &arrived {
                writer.apply(step).unwrap_or_else(|e| panic!("{e}: {step:?}"));
            }
        }
        steps
    }

    /// Look for what nobody has marked.
    fn find_edits(&mut self) {
        let seen = WorkspaceScan::open(self.here.path()).unwrap().look().unwrap();
        self.reader.compare(&seen).unwrap();
    }

    fn check(&mut self) -> Vec<WorkspaceStep> {
        let steps = self.copy();
        assert_eq!(seen(self.there.path()), seen(self.here.path()));
        steps
    }
}

/// How many bytes of content `steps` carry.
fn carried(steps: &[WorkspaceStep]) -> usize {
    let carried = |step: &WorkspaceStep| if let WorkspaceStep::Data { data, .. } = step { data.len() } else { 0 };
    steps.iter().map(carried).sum()
}

#[test]
fn the_first_copy_has_everything_and_nothing_else() {
    let mut pair = Pair::new();
    fs::create_dir_all(pair.at("a/b/c")).unwrap();
    fs::write(pair.at("a/b/file"), vec![7; DATA_PER_STEP + 5]).unwrap();
    fs::write(pair.at("a/empty"), b"").unwrap();
    symlink("../outside", pair.at("a/link")).unwrap();
    fs::hard_link(pair.at("a/b/file"), pair.at("a/b/c/other")).unwrap();
    let odd_name = pair.here.path().join(OsStr::from_bytes(b"not \xff text"));
    let written = fs::write(&odd_name, b"odd");
    // The file system of a Mac has names in UTF-8 only.
    assert!(written.is_ok() || cfg!(target_os = "macos"), "{written:?}");
    OwnerStore::Recorded.set(&pair.at("a/empty"), GuestOwner { uid: 1000, gid: 1001 }).unwrap();
    fs::set_permissions(pair.at("a/b"), Permissions::from_mode(0o2751)).unwrap();
    fs::create_dir(pair.there.path().join("stale")).unwrap();
    fs::write(pair.there.path().join("stale/file"), b"of an earlier shadow").unwrap();
    pair.check();
    assert_eq!(fs::metadata(pair.there.path().join("a/b/file")).unwrap().nlink(), 2);
    // Nothing changed since.
    assert_eq!(pair.check(), []);
}

#[test]
fn a_change_of_a_large_file_carries_that_and_not_the_file() {
    let mut pair = Pair::new();
    fs::write(pair.at("large"), vec![1; 5 * DATA_PER_STEP]).unwrap();
    pair.check();

    let large = OpenOptions::new().write(true).open(pair.at("large")).unwrap();
    for offset in [10, 3 * DATA_PER_STEP as u64] {
        large.write_all_at(b"changed", offset).unwrap();
        pair.note("large", WorkspaceChange::Content { offset, length: 7 });
    }
    assert_eq!(carried(&pair.check()), 2 * 4096);

    // What was cut off is zero when the file grows again.
    large.set_len(100).unwrap();
    large.set_len(4 * DATA_PER_STEP as u64).unwrap();
    pair.note("large", WorkspaceChange::Content { offset: 100, length: u64::MAX });
    pair.check();
    let there = fs::read(pair.there.path().join("large")).unwrap();
    assert!(there[100..].iter().all(|&byte| byte == 0));

    fs::set_permissions(pair.at("large"), Permissions::from_mode(0o600)).unwrap();
    pair.note("large", WorkspaceChange::Attributes);
    assert_eq!(carried(&pair.check()), 0);
}

#[test]
fn holes_are_not_carried() {
    let mut pair = Pair::new();
    let sparse = File::create(pair.at("sparse")).unwrap();
    let size = 64 * DATA_PER_STEP as u64;
    sparse.set_len(size).unwrap();
    sparse.write_all_at(b"end", size - 3).unwrap();
    let steps = pair.check();
    assert!(carried(&steps) <= DATA_PER_STEP, "{} bytes", carried(&steps));
}

#[test]
fn what_is_gone_moved_or_replaced_is_so_in_the_copy() {
    let mut pair = Pair::new();
    fs::create_dir_all(pair.at("dir/sub")).unwrap();
    for name in ["dir/file", "dir/sub/file", "gone", "becomes-dir", "becomes-link"] {
        fs::write(pair.at(name), name).unwrap();
    }
    fs::create_dir(pair.at("becomes-file")).unwrap();
    fs::write(pair.at("becomes-file/inner"), b"inner").unwrap();
    pair.check();

    fs::remove_file(pair.at("gone")).unwrap();
    pair.made("gone");
    fs::rename(pair.at("dir"), pair.at("moved")).unwrap();
    pair.made("dir");
    pair.made("moved");
    fs::remove_file(pair.at("becomes-dir")).unwrap();
    fs::create_dir(pair.at("becomes-dir")).unwrap();
    pair.made("becomes-dir");
    pair.write("becomes-dir/new", b"new");
    fs::remove_dir_all(pair.at("becomes-file")).unwrap();
    pair.write("becomes-file", b"file");
    fs::remove_file(pair.at("becomes-link")).unwrap();
    symlink("moved", pair.at("becomes-link")).unwrap();
    pair.made("becomes-link");
    pair.check();
}

#[test]
fn names_of_one_file_stay_names_of_one_file() {
    let mut pair = Pair::new();
    fs::create_dir(pair.at("dir")).unwrap();
    fs::write(pair.at("alone"), vec![1; 9000]).unwrap();
    pair.check();

    // The new name is of a file that had no other one when it was copied.
    fs::hard_link(pair.at("alone"), pair.at("dir/second")).unwrap();
    pair.note("alone", WorkspaceChange::Attributes);
    pair.made("dir/second");
    assert_eq!(carried(&pair.check()), 0);
    // A write by one name is seen by the other.
    fs::write(pair.at("alone"), vec![2; 9000]).unwrap();
    pair.note("alone", WorkspaceChange::Content { offset: 0, length: u64::MAX });
    pair.check();

    // One of the names moves, and the other stays.
    fs::rename(pair.at("dir"), pair.at("renamed")).unwrap();
    pair.made("dir");
    pair.made("renamed");
    assert_eq!(carried(&pair.check()), 0);
    // Both move, so that the copy has none of them left to link to.
    for (from, to) in [("renamed", "again"), ("alone", "together")] {
        fs::rename(pair.at(from), pair.at(to)).unwrap();
        pair.made(from);
        pair.made(to);
    }
    assert_eq!(carried(&pair.check()), 9000);
}

#[test]
fn a_mode_that_locks_this_process_out_is_no_obstacle_and_stays() {
    let mut pair = Pair::new();
    fs::create_dir(pair.at("locked")).unwrap();
    fs::write(pair.at("locked/file"), b"1").unwrap();
    pair.check();
    let lock = |root: &Path, locked: bool| {
        let modes = if locked { [("locked/file", 0), ("locked", 0)] } else { [("locked", 0o700), ("locked/file", 0o600)] };
        for (name, mode) in modes {
            fs::set_permissions(root.join(name), Permissions::from_mode(mode)).unwrap();
        }
    };
    lock(pair.here.path(), true);
    pair.note("locked/file", WorkspaceChange::Attributes);
    pair.note("locked", WorkspaceChange::Attributes);
    pair.copy();

    let file = pair.at("locked/file");
    lock(pair.here.path(), false);
    fs::write(&file, b"22").unwrap();
    fs::hard_link(&file, pair.at("locked/link")).unwrap();
    lock(pair.here.path(), true);
    pair.note("locked/file", WorkspaceChange::Content { offset: 0, length: 2 });
    pair.made("locked/link");
    pair.copy();
    for root in [pair.here.path(), pair.there.path()] {
        assert_eq!(fs::metadata(root.join("locked")).unwrap().mode() & 0o777, 0);
        lock(root, false);
    }
    assert_eq!(fs::read(pair.there.path().join("locked/file")).unwrap(), b"22");
    let link = fs::metadata(pair.there.path().join("locked/link")).unwrap();
    assert_eq!((link.nlink(), link.len()), (2, 2));

    fs::remove_dir_all(pair.at("locked")).unwrap();
    pair.made("locked");
    fs::set_permissions(pair.there.path().join("locked"), Permissions::from_mode(0o000)).unwrap();
    pair.check();
}

/// The next of a fixed sequence of numbers that look random.
fn next(state: &mut u64, below: u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state % below
}

/// Do one thing that a guest could, and note it as a server of files would.
fn act(pair: &Pair, random: &mut u64) {
    const NAMES: [&str; 6] = ["a", "b", "a/c", "b/c", "a/c/d", "b/c/d"];
    let name = NAMES[next(random, 6) as usize];
    let other = NAMES[next(random, 6) as usize];
    let (path, target) = (pair.at(name), pair.at(other));
    let found = fs::symlink_metadata(&path).ok();
    let is_file = found.as_ref().is_some_and(fs::Metadata::is_file);
    match next(random, 10) {
        0 | 1 if fs::create_dir(&path).is_ok() => pair.made(name),
        2 if found.is_none() && fs::write(&path, vec![1; next(random, 20_000) as usize]).is_ok() => pair.made(name),
        3 | 4 if is_file => {
            let (offset, length) = (next(random, 30_000), 1 + next(random, 9000));
            let file = OpenOptions::new().write(true).open(&path).unwrap();
            file.write_all_at(&vec![next(random, 256) as u8; length as usize], offset).unwrap();
            pair.note(name, WorkspaceChange::Content { offset, length });
        }
        5 if is_file => {
            let size = next(random, 20_000);
            OpenOptions::new().write(true).open(&path).unwrap().set_len(size).unwrap();
            pair.note(name, WorkspaceChange::Content { offset: size, length: u64::MAX });
        }
        6 if fs::rename(&path, &target).is_ok() => {
            pair.made(name);
            pair.made(other);
        }
        7 if is_file && fs::hard_link(&path, &target).is_ok() => {
            pair.note(name, WorkspaceChange::Attributes);
            pair.made(other);
        }
        8 if found.as_ref().is_some_and(|found| if found.is_dir() { fs::remove_dir_all(&path) } else { fs::remove_file(&path) }.is_ok()) => {
            pair.made(name);
        }
        9 if symlink("a", &path).is_ok() => pair.made(name),
        _ => {}
    }
    // The server would have told of a file by the name it has, and not of one that a link leads to.
    if [name, other].iter().any(|name| leads_through_link(pair.here.path(), name)) {
        pair.made("");
    }
}

fn leads_through_link(root: &Path, name: &str) -> bool {
    Path::new(name).ancestors().skip(1).any(|above| root.join(above).is_symlink())
}

#[test]
fn a_copy_that_follows_a_guest_never_differs_from_it() {
    for seed in 1..=60 {
        let mut pair = Pair::new();
        let mut random = seed;
        for _ in 0..12 {
            for _ in 0..next(&mut random, 9) {
                act(&pair, &mut random);
            }
            pair.copy();
            assert_eq!(seen(pair.there.path()), seen(pair.here.path()), "seed {seed}");
        }
    }
}

#[test]
fn a_file_that_changes_while_it_is_read_is_right_after_the_next_read() {
    let mut pair = Pair::new();
    fs::create_dir(pair.at("dir")).unwrap();
    fs::write(pair.at("dir/file"), b"before").unwrap();
    let marks = pair.log.take();
    pair.write("dir/file", b"after");
    fs::write(pair.at("dir/short-lived"), b"x").unwrap();
    pair.made("dir/short-lived");
    let mut steps = pair.reader.read(marks).unwrap();
    fs::remove_file(pair.at("dir/short-lived")).unwrap();
    pair.made("dir/short-lived");
    steps.extend(pair.reader.read(pair.log.take()).unwrap());
    let writer = WorkspaceWriter::open(pair.there.path(), OwnerStore::Recorded).unwrap();
    for step in &steps {
        writer.apply(step).unwrap();
    }
    assert_eq!(seen(pair.there.path()), seen(pair.here.path()));
}

#[test]
fn a_mark_for_what_is_gone_says_that_it_is_gone() {
    let mut pair = Pair::new();
    fs::write(pair.at("file"), b"x").unwrap();
    pair.check();
    fs::remove_file(pair.at("file")).unwrap();
    pair.note("file", WorkspaceChange::Content { offset: 0, length: 1 });
    let steps = pair.copy();
    assert_eq!(steps, [WorkspaceStep::Remove { path: b"file".to_vec() }]);
    assert!(!pair.there.path().join("file").exists());
}

#[test]
fn no_step_reaches_out_of_the_workspace() {
    let (outside, there) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    fs::write(outside.path().join("secret"), b"secret").unwrap();
    symlink(outside.path(), there.path().join("way-out")).unwrap();
    symlink(outside.path().join("secret"), there.path().join("file")).unwrap();
    let writer = WorkspaceWriter::open(there.path(), OwnerStore::Recorded).unwrap();
    let attributes = StepAttributes { mode: Some(0), owner: None, modified: (0, 0) };
    let steps = |path: &[u8]| {
        let path = path.to_vec();
        [
            WorkspaceStep::File { path: path.clone(), size: 0 },
            WorkspaceStep::Data { path: path.clone(), offset: 0, data: b"changed".to_vec() },
            WorkspaceStep::Directory { path: path.clone() },
            WorkspaceStep::SymbolicLink { path: path.clone(), target: b"x".to_vec() },
            WorkspaceStep::HardLink { path: b"stolen".to_vec(), existing: path.clone() },
            WorkspaceStep::Attributes { path, attributes: attributes.clone() },
        ]
    };
    for path in [&b"way-out/secret"[..], b"file/x"] {
        for step in steps(path) {
            assert!(writer.apply(&step).is_err(), "{step:?}");
        }
        writer.apply(&WorkspaceStep::Remove { path: path.to_vec() }).unwrap();
    }
    for path in [&b"../secret"[..], b"/etc", b"a//b", b"./a", b"a/..", b"a\0b"] {
        let remove = WorkspaceStep::Remove { path: path.to_vec() };
        for step in steps(path).iter().chain([&remove]) {
            assert_eq!(writer.apply(step).unwrap_err().kind(), ErrorKind::InvalidInput, "{step:?}");
        }
    }
    // The link itself is a file like others, and what it leads to is not.
    assert!(writer.apply(&WorkspaceStep::File { path: b"file".to_vec(), size: 0 }).is_err());
    writer.apply(&WorkspaceStep::Remove { path: Vec::new() }).unwrap();
    assert_eq!(fs::read_dir(there.path()).unwrap().count(), 0);
    assert_eq!(fs::read(outside.path().join("secret")).unwrap(), b"secret");
}

#[cfg(target_os = "linux")]
#[test]
fn pipes_and_sockets_are_made_and_devices_are_refused() {
    use crate::workspace_changes::WorkspaceMarks;
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    use std::os::unix::fs::FileTypeExt;

    let mut pair = Pair::new();
    for (name, kind) in [("pipe", FileType::Fifo), ("socket", FileType::Socket)] {
        mknodat(CWD, pair.at(name), kind, Mode::from_raw_mode(0o600), 0).unwrap();
    }
    pair.check();
    assert!(fs::symlink_metadata(pair.there.path().join("pipe")).unwrap().file_type().is_fifo());
    let writer = WorkspaceWriter::open(pair.there.path(), OwnerStore::Recorded).unwrap();
    let device = WorkspaceStep::Special { path: b"disk".to_vec(), kind: 0o060_000 };
    assert_eq!(writer.apply(&device).unwrap_err().kind(), ErrorKind::InvalidInput);

    let mut dev = WorkspaceReader::open(Path::new("/dev"), OwnerStore::Fixed).unwrap();
    let mut marks = WorkspaceMarks::default();
    marks.note(Path::new("null"), WorkspaceChange::Name);
    assert_eq!(dev.read(marks).unwrap_err().kind(), ErrorKind::InvalidInput);
}

#[test]
fn what_the_owner_of_the_host_changes_is_found() {
    let mut pair = Pair::new();
    fs::create_dir_all(pair.at("dir/sub")).unwrap();
    for name in ["dir/edited", "dir/sub/removed", "dir/sub/moved", "locked", "same"] {
        fs::write(pair.at(name), name).unwrap();
    }
    fs::hard_link(pair.at("dir/edited"), pair.at("other name")).unwrap();
    pair.check();

    fs::write(pair.at("dir/edited"), "by the owner").unwrap();
    fs::remove_file(pair.at("dir/sub/removed")).unwrap();
    fs::rename(pair.at("dir/sub/moved"), pair.at("dir/new name")).unwrap();
    fs::create_dir_all(pair.at("new/deep")).unwrap();
    fs::write(pair.at("new/deep/file"), "new").unwrap();
    fs::set_permissions(pair.at("locked"), Permissions::from_mode(0o400)).unwrap();
    pair.find_edits();
    let steps = pair.check();
    assert!(!steps.iter().any(|step| matches!(step, WorkspaceStep::File { path, .. } if path == b"same")), "{steps:?}");

    // It was read, so it is no difference any more.
    pair.find_edits();
    assert_eq!(pair.check(), []);
}

#[test]
fn what_a_guest_changes_is_not_read_again_as_an_edit() {
    let mut pair = Pair::new();
    fs::create_dir(pair.at("dir")).unwrap();
    fs::write(pair.at("dir/large"), vec![1; 4 * DATA_PER_STEP]).unwrap();
    fs::hard_link(pair.at("dir/large"), pair.at("also large")).unwrap();
    pair.check();
    let patch = |pair: &Pair| {
        OpenOptions::new().write(true).open(pair.at("dir/large")).unwrap().write_at(b"patch", 9).unwrap();
        pair.note("dir/large", WorkspaceChange::Content { offset: 9, length: 5 });
    };

    // Found before the next read, whose marks have it, under both names of the file.
    patch(&pair);
    pair.find_edits();
    assert!(carried(&pair.check()) < DATA_PER_STEP);

    // Seen before a read and compared after it, or the other way round.
    patch(&pair);
    let seen = WorkspaceScan::open(pair.here.path()).unwrap().look().unwrap();
    assert!(carried(&pair.check()) < DATA_PER_STEP);
    pair.reader.compare(&seen).unwrap();
    assert_eq!(pair.check(), []);
    let seen = WorkspaceScan::open(pair.here.path()).unwrap().look().unwrap();
    patch(&pair);
    assert!(carried(&pair.check()) < DATA_PER_STEP);
    pair.reader.compare(&seen).unwrap();
    assert_eq!(pair.check(), []);

    // What a mode hides from this process is not gone.
    fs::set_permissions(pair.at("dir"), Permissions::from_mode(0o000)).unwrap();
    pair.note("dir", WorkspaceChange::Attributes);
    pair.copy();
    pair.find_edits();
    let steps = pair.reader.read(pair.log.take()).unwrap();
    for root in [pair.here.path(), pair.there.path()] {
        fs::set_permissions(root.join("dir"), Permissions::from_mode(0o755)).unwrap();
    }
    assert_eq!(steps, []);
}
