//! Which files of its workspace a guest changed since someone last asked.
//!
//! Whoever serves the workspace to the guest notes every change here before the guest learns that its request is done. The log holds paths and ranges and no data, so it grows with what is different and not with how often it was written. What is there now is for the reader to look up.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use minicbor::{Decode, Encode};

/// Ranges are noted in whole blocks of this many bytes. Sending the rest of a block costs less than naming one more range.
const BLOCK: u64 = 4096;

/// An end that is the end of the file, however long that is when someone looks.
const END_OF_FILE: u64 = u64::MAX;

/// What became different about a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceChange {
    /// `length` bytes of the file from `offset` on, or all up to its end if that is [`u64::MAX`]. Its size may differ too.
    Content { offset: u64, length: u64 },
    /// The mode, the owner or the times.
    Attributes,
    /// Whatever the path leads to, with everything below it.
    Name,
}

/// The bytes of a file from `start` to before `end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
pub struct ByteRange {
    #[n(0)]
    pub start: u64,
    #[n(1)]
    pub end: u64,
}

impl ByteRange {
    /// Whether everything from its start on is different, so that nothing that was there is worth keeping.
    pub fn is_open(self) -> bool {
        self.end == END_OF_FILE
    }
}

/// A path that changed.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct MarkedPath {
    /// Relative to the workspace, which is itself the empty path. The bytes are those that the guest chose.
    #[cbor(n(0), with = "minicbor::bytes")]
    pub path: Vec<u8>,
    /// The ranges that changed in the file that is still the same one, in order and apart from each other. `None` if the path may lead to something else than before.
    #[n(1)]
    pub ranges: Option<Vec<ByteRange>>,
}

/// The paths that changed, each at most once and none below one that may lead to something else.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceMarks(BTreeMap<Vec<u8>, Option<BTreeMap<u64, u64>>>);

/// `path` as a mark has it.
fn bytes_of(path: &Path) -> Vec<u8> {
    path.as_os_str().as_encoded_bytes().to_vec()
}

/// The paths that `path` is below, with itself first and the workspace last.
fn upwards(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::successors(Some(path), |path| {
        if path.is_empty() {
            return None;
        }
        let slash = path.iter().rposition(|&byte| byte == b'/');
        Some(&path[..slash.unwrap_or(0)])
    })
}

/// Whether `path` is `above` or below it.
pub(crate) fn is_within(path: &[u8], above: &[u8]) -> bool {
    above.is_empty() || path.strip_prefix(above).is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
}

impl WorkspaceMarks {
    /// All of the workspace may be different.
    pub fn everything() -> Self {
        Self(BTreeMap::from([(Vec::new(), None)]))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether these are the marks of [`Self::everything`].
    pub fn is_everything(&self) -> bool {
        matches!(self.0.get(b"".as_slice()), Some(None))
    }

    pub fn note(&mut self, path: &Path, change: WorkspaceChange) {
        let path = bytes_of(path);
        match change {
            WorkspaceChange::Name => self.replace(path),
            WorkspaceChange::Attributes => self.touch(path, None),
            WorkspaceChange::Content { offset, length } => {
                let end = offset.saturating_add(length);
                let end = end.checked_next_multiple_of(BLOCK).unwrap_or(END_OF_FILE);
                self.touch(path, Some(ByteRange { start: offset - offset % BLOCK, end }));
            }
        }
    }

    /// Note that `path` may lead to something else.
    fn replace(&mut self, path: Vec<u8>) {
        if upwards(&path).any(|above| matches!(self.0.get(above), Some(None))) {
            return;
        }
        self.0.retain(|other, _| !is_within(other, &path));
        self.0.insert(path, None);
    }

    /// Note that the file at `path` changed, in `range` if there is one.
    fn touch(&mut self, path: Vec<u8>, range: Option<ByteRange>) {
        if upwards(&path).any(|above| matches!(self.0.get(above), Some(None))) {
            return;
        }
        let Some(ranges) = self.0.entry(path).or_insert_with(|| Some(BTreeMap::new())) else { return };
        let Some(ByteRange { mut start, mut end }) = range else { return };
        // Join it with the ranges that it overlaps or meets.
        while let Some((&before, &until)) = ranges.range(..=end).next_back() {
            if until < start {
                break;
            }
            ranges.remove(&before);
            start = start.min(before);
            end = end.max(until);
        }
        ranges.insert(start, end);
    }

    /// Whether whoever reads what these lead to reads what is at `path`.
    #[cfg(unix)]
    pub(crate) fn cover(&self, path: &[u8]) -> bool {
        self.0.contains_key(path) || upwards(path).any(|above| matches!(self.0.get(above), Some(None)))
    }

    /// The files that are still the same ones.
    #[cfg(unix)]
    pub(crate) fn touched(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().filter(|(_, ranges)| ranges.is_some()).map(|(path, _)| path.as_slice())
    }

    /// Add `more` to these.
    pub fn merge(&mut self, more: Self) {
        for (path, ranges) in more.0 {
            let Some(ranges) = ranges else {
                self.replace(path);
                continue;
            };
            self.touch(path.clone(), None);
            for (start, end) in ranges {
                self.touch(path.clone(), Some(ByteRange { start, end }));
            }
        }
    }

    /// The marks in an order in which a directory comes before what is in it.
    pub fn into_paths(self) -> Vec<MarkedPath> {
        let ranges = |ranges: BTreeMap<u64, u64>| ranges.into_iter().map(|(start, end)| ByteRange { start, end }).collect();
        self.0.into_iter().map(|(path, marked)| MarkedPath { path, ranges: marked.map(ranges) }).collect()
    }
}

impl From<Vec<MarkedPath>> for WorkspaceMarks {
    fn from(paths: Vec<MarkedPath>) -> Self {
        let ranges = |ranges: Vec<ByteRange>| ranges.into_iter().map(|range| (range.start, range.end)).collect();
        let mut marks = Self::default();
        marks.merge(Self(paths.into_iter().map(|marked| (marked.path, marked.ranges.map(ranges))).collect()));
        marks
    }
}

/// The marks of one workspace, for as long as someone wants to know what changes in it.
#[derive(Debug, Default)]
pub struct WorkspaceLog(Mutex<Option<WorkspaceMarks>>);

impl WorkspaceLog {
    fn marks(&self) -> MutexGuard<'_, Option<WorkspaceMarks>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Note changes from now on. Nobody knows what came before, so everything may be different at first.
    pub fn start(&self) {
        *self.marks() = Some(WorkspaceMarks::everything());
    }

    /// Note nothing more, and forget what was noted.
    pub fn stop(&self) {
        *self.marks() = None;
    }

    /// `path` is different on the disk. It is relative to the workspace.
    pub fn note(&self, path: &Path, change: WorkspaceChange) {
        if let Some(marks) = self.marks().as_mut() {
            marks.note(path, change);
        }
    }

    /// What changed since the last call. Without [`Self::start`] before it, that is unknown and so everything.
    pub fn take(&self) -> WorkspaceMarks {
        self.marks().as_mut().map_or_else(WorkspaceMarks::everything, std::mem::take)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(offset: u64, length: u64) -> WorkspaceChange {
        WorkspaceChange::Content { offset, length }
    }

    /// The start and the end of each range of a file that is still the same one.
    type Ranges = Option<Vec<(u64, u64)>>;

    fn marked(changes: &[(&str, WorkspaceChange)]) -> Vec<(String, Ranges)> {
        let mut marks = WorkspaceMarks::default();
        for &(path, change) in changes {
            marks.note(Path::new(path), change);
        }
        let pairs = |ranges: Vec<ByteRange>| ranges.iter().map(|range| (range.start, range.end)).collect();
        let named = |marked: MarkedPath| (String::from_utf8(marked.path).unwrap(), marked.ranges.map(pairs));
        marks.into_paths().into_iter().map(named).collect()
    }

    #[test]
    fn ranges_are_whole_blocks_and_join_where_they_meet() {
        let ranges = |changes: &[(u64, u64)]| {
            let changes: Vec<_> = changes.iter().map(|&(offset, length)| ("file", content(offset, length))).collect();
            marked(&changes).remove(0).1.unwrap()
        };
        assert_eq!(ranges(&[(5, 1)]), [(0, 4096)]);
        assert_eq!(ranges(&[(4095, 2)]), [(0, 8192)]);
        assert_eq!(ranges(&[(20_000, 1), (0, 1)]), [(0, 4096), (16_384, 20_480)]);
        assert_eq!(ranges(&[(0, 1), (8192, 1), (4096, 1)]), [(0, 12_288)]);
        assert_eq!(ranges(&[(0, 1), (40_960, 4096), (8192, 1), (0, 50_000)]), [(0, 53_248)]);
        assert_eq!(ranges(&[(0, 100_000), (8192, 1)]), [(0, 102_400)]);
        // The end of the file is no block, and swallows what comes after its start.
        assert_eq!(ranges(&[(90_000, 1), (0, 1), (8193, u64::MAX)]), [(0, 4096), (8192, u64::MAX)]);
    }

    #[test]
    fn a_path_that_leads_to_something_else_covers_what_is_below_it() {
        let name = WorkspaceChange::Name;
        let changes = [
            ("dir/file", content(0, 1)),
            ("dir-too", WorkspaceChange::Attributes),
            ("dir/sub", name),
            ("dir", name),
            ("dir/later", content(0, 1)),
            ("dir/later", name),
        ];
        assert_eq!(marked(&changes), [("dir".into(), None), ("dir-too".into(), Some(vec![]))]);
        assert_eq!(marked(&[("dir", name), ("", WorkspaceChange::Attributes), ("", name)]), [(String::new(), None)]);
        // Its attributes alone say nothing of what is in it.
        let both = marked(&[("", WorkspaceChange::Attributes), ("file", name)]);
        assert_eq!(both, [(String::new(), Some(vec![])), ("file".into(), None)]);
    }

    #[test]
    fn marks_that_travel_or_are_merged_say_the_same() {
        let changes = [
            ("dir/file", content(0, 1)),
            ("dir/file", content(50_000, 1)),
            ("new", WorkspaceChange::Name),
            ("mode", WorkspaceChange::Attributes),
            ("dir/file", content(4096, 1)),
            ("late", content(0, u64::MAX)),
            ("late", WorkspaceChange::Name),
        ];
        let mut all = WorkspaceMarks::default();
        for (path, change) in changes {
            all.note(Path::new(path), change);
        }
        for split in 0..=changes.len() {
            let mut halves = [WorkspaceMarks::default(), WorkspaceMarks::default()];
            for (at, (path, change)) in changes.into_iter().enumerate() {
                halves[usize::from(at >= split)].note(Path::new(path), change);
            }
            let [mut first, second] = halves;
            let sent = minicbor::to_vec(second.into_paths()).unwrap();
            first.merge(minicbor::decode::<Vec<MarkedPath>>(&sent).unwrap().into());
            assert_eq!(first, all, "after {split} changes");
        }
    }

    #[test]
    fn a_log_that_was_not_started_knows_of_nothing_that_stayed_the_same() {
        let log = WorkspaceLog::default();
        assert!(log.take().is_everything());
        log.start();
        assert!(log.take().is_everything());
        assert!(log.take().is_empty());
        log.note(Path::new("file"), content(0, 1));
        let marks = log.take();
        assert!(!marks.is_empty() && !marks.is_everything());
        assert!(log.take().is_empty());
        log.stop();
        log.note(Path::new("file"), content(0, 1));
        assert!(log.take().is_everything());
    }
}
