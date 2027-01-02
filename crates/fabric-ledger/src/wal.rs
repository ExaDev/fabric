//! The log of a ledger: records that each link to the one before, and in place of those that were reclaimed only the digests that keep the links whole.
//!
//! A log on disk has a file for each record and one for each run of reclaimed records, named after the number of the first. A file is there in full or not at all. What a run covers is deleted after the file of the run is durable, so a crash leaves files too many and never a hole, and [`Wal::open`] deletes those.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use fabric_schema::clock::BootTime;
use fabric_schema::cose::LedgerLogRecord;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

use crate::LedgerAuditEntry;

/// The extensions of the files of a record and of a run of reclaimed ones, and of a file that is being written.
const RECORD: &str = "record";
const GAP: &str = "gap";
const UNFINISHED: &str = "tmp";

/// What a reclaim removed from the log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reclaimed {
    pub records: usize,
    /// The bytes of the signed envelopes in them.
    pub bytes: usize,
}

/// A run of records that were reclaimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct Gap {
    #[n(0)]
    first_seq: u64,
    #[n(1)]
    last_seq: u64,
    /// The digest of the record before the run.
    #[n(2)]
    prev_digest: Digest32,
    /// The digest of the last record of the run.
    #[n(3)]
    last_digest: Digest32,
}

/// The file of a record.
#[derive(Encode, Decode)]
#[cbor(map)]
struct Stored {
    #[n(0)]
    record: LedgerLogRecord,
    #[n(1)]
    audit: LedgerAuditEntry,
}

#[derive(Debug)]
enum Entry {
    Record(LedgerLogRecord),
    Gap(Gap),
}

impl Entry {
    fn first_seq(&self) -> u64 {
        match self {
            Self::Record(record) => record.seq,
            Self::Gap(gap) => gap.first_seq,
        }
    }

    fn last_seq(&self) -> u64 {
        match self {
            Self::Record(record) => record.seq,
            Self::Gap(gap) => gap.last_seq,
        }
    }

    fn prev_digest(&self) -> Digest32 {
        match self {
            Self::Record(record) => record.prev_record_digest,
            Self::Gap(gap) => gap.prev_digest,
        }
    }

    fn digest(&self) -> Digest32 {
        match self {
            Self::Record(record) => digest_of(record),
            Self::Gap(gap) => gap.last_digest,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Wal {
    entries: Vec<Entry>,
    /// Where the files are, or `None` for a log that ends with the process.
    dir: Option<PathBuf>,
}

fn digest_of(record: &LedgerLogRecord) -> Digest32 {
    let mut h = blake3::Hasher::new();
    h.update(b"fabric/ledger/wal/v1");
    h.update(&record.seq.to_le_bytes());
    h.update(&record.recorded_at_boot.as_millis().to_le_bytes());
    h.update(&record.prev_record_digest.0);
    h.update(&record.signed_envelope_cbor);
    Digest32(*h.finalize().as_bytes())
}

/// What the first record has for the digest of the one before it.
const LOG_START: Digest32 = Digest32([0; 32]);

fn failed(what: &str, path: &Path) -> impl FnOnce(io::Error) -> FabricError {
    let context = format!("{what} {}", path.display());
    move |e| FabricError::Transport(format!("{context}: {e}"))
}

fn file_of(dir: &Path, first_seq: u64, extension: &str) -> PathBuf {
    dir.join(format!("{first_seq:020}.{extension}"))
}

/// Make the names in `dir` durable. Only Unix has to be asked to.
fn sync_names(dir: &Path) -> FabricResult<()> {
    #[cfg(unix)]
    File::open(dir).and_then(|dir| dir.sync_all()).map_err(failed("sync", dir))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Durably create the file `target`, so that a crash leaves all of it or nothing.
fn write_durable(target: &Path, content: &impl Encode<()>) -> FabricResult<()> {
    let bytes = minicbor::to_vec(content)
        .map_err(|e| FabricError::InvalidState(format!("encode {}: {e}", target.display())))?;
    let unfinished = target.with_extension(UNFINISHED);
    File::create(&unfinished)
        .and_then(|mut file| file.write_all(&bytes).and_then(|()| file.sync_all()))
        .map_err(failed("write", &unfinished))?;
    fs::rename(&unfinished, target).map_err(failed("write", target))?;
    target.parent().map_or(Ok(()), sync_names)
}

fn read<T: for<'b> Decode<'b, ()>>(path: &Path) -> FabricResult<T> {
    let bytes = fs::read(path).map_err(failed("read", path))?;
    minicbor::decode(&bytes)
        .map_err(|e| FabricError::InvalidState(format!("decode {}: {e}", path.display())))
}

fn delete(path: &Path) -> FabricResult<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(failed("delete", path)(e)),
        _ => Ok(()),
    }
}

impl Wal {
    /// Open the log in `dir`, which is created if it is not there. Returns the audit entry of each record as well.
    ///
    /// Fails if a file cannot be read, a record is missing or a link is broken.
    pub(crate) fn open(dir: &Path) -> FabricResult<(Self, Vec<LedgerAuditEntry>)> {
        fs::create_dir_all(dir).map_err(failed("create", dir))?;
        let mut gaps: Vec<Gap> = Vec::new();
        let mut records: BTreeMap<u64, Stored> = BTreeMap::new();
        for entry in fs::read_dir(dir).map_err(failed("list", dir))? {
            let path = entry.map_err(failed("list", dir))?.path();
            match path.extension().and_then(|extension| extension.to_str()) {
                Some(RECORD) => {
                    let stored: Stored = read(&path)?;
                    records.insert(stored.record.seq, stored);
                }
                Some(GAP) => gaps.push(read(&path)?),
                Some(UNFINISHED) => delete(&path)?,
                _ => {
                    return Err(FabricError::InvalidState(format!(
                        "{} is no file of a ledger",
                        path.display()
                    )));
                }
            }
        }
        // Of two runs with a record in common, one holds the other, and starts no later and ends no earlier.
        gaps.sort_by_key(|gap| (gap.first_seq, std::cmp::Reverse(gap.last_seq)));
        let mut kept: Vec<Gap> = Vec::new();
        for gap in gaps {
            if kept.last().is_some_and(|before| gap.last_seq <= before.last_seq) {
                delete(&file_of(dir, gap.first_seq, GAP))?;
            } else {
                kept.push(gap);
            }
        }
        for gap in &kept {
            for (&seq, _) in records.range(gap.first_seq..=gap.last_seq) {
                delete(&file_of(dir, seq, RECORD))?;
            }
            records.retain(|seq, _| !(gap.first_seq..=gap.last_seq).contains(seq));
        }
        let mut audit = Vec::with_capacity(records.len());
        let mut entries: Vec<Entry> = kept.into_iter().map(Entry::Gap).collect();
        for Stored { record, audit: entry } in records.into_values() {
            audit.push(entry);
            entries.push(Entry::Record(record));
        }
        entries.sort_by_key(Entry::first_seq);
        let wal = Self { entries, dir: Some(dir.to_owned()) };
        wal.verify()?;
        Ok((wal, audit))
    }

    /// Append a record, which `audit` gives the entry of from its number. Returns that number once the record is durable. The log is as before if this fails.
    pub(crate) fn append(
        &mut self,
        recorded_at_boot: BootTime,
        signed_envelope_cbor: Vec<u8>,
        audit: impl FnOnce(u64) -> LedgerAuditEntry,
    ) -> FabricResult<LedgerAuditEntry> {
        let (seq, prev_record_digest) =
            self.entries.last().map_or((1, LOG_START), |last| (last.last_seq() + 1, last.digest()));
        let record = LedgerLogRecord { seq, recorded_at_boot, prev_record_digest, signed_envelope_cbor };
        let stored = Stored { record, audit: audit(seq) };
        if let Some(dir) = &self.dir {
            write_durable(&file_of(dir, seq, RECORD), &stored)?;
        }
        self.entries.push(Entry::Record(stored.record));
        Ok(stored.audit)
    }

    pub(crate) fn records(&self) -> impl Iterator<Item = &LedgerLogRecord> {
        self.entries.iter().filter_map(|entry| match entry {
            Entry::Record(record) => Some(record),
            Entry::Gap(_) => None,
        })
    }

    pub(crate) fn record(&self, seq: u64) -> Option<&LedgerLogRecord> {
        let at = self.entries.binary_search_by_key(&seq, Entry::first_seq).ok()?;
        match &self.entries[at] {
            Entry::Record(record) => Some(record),
            Entry::Gap(_) => None,
        }
    }

    /// Check that no number is missing and that every link holds. Returns how many records there are.
    pub(crate) fn verify(&self) -> FabricResult<usize> {
        let (mut expected_seq, mut expected_prev) = (1, LOG_START);
        for entry in &self.entries {
            if entry.first_seq() != expected_seq {
                return Err(FabricError::InvalidState(format!("WAL record {expected_seq} is missing")));
            }
            if entry.prev_digest() != expected_prev {
                return Err(FabricError::InvalidState(format!(
                    "WAL prev_record_digest mismatch at seq {}",
                    entry.first_seq()
                )));
            }
            (expected_seq, expected_prev) = (entry.last_seq() + 1, entry.digest());
        }
        Ok(self.records().count())
    }

    /// Remove the records numbered in `seqs`. Fails without a change if a link is broken, because the digests that replace the records would hide it. If a file cannot be deleted, the records are removed all the same, and the next [`Self::open`] deletes it.
    pub(crate) fn reclaim(&mut self, seqs: &BTreeSet<u64>) -> FabricResult<Reclaimed> {
        self.verify()?;
        let goes = |entry: &Entry| match entry {
            Entry::Record(record) => seqs.contains(&record.seq),
            Entry::Gap(_) => true,
        };
        let mut runs: Vec<Gap> = Vec::new();
        let mut goes_on = false;
        for entry in &self.entries {
            if !goes(entry) {
                goes_on = false;
                continue;
            }
            match runs.last_mut().filter(|_| goes_on) {
                Some(run) => (run.last_seq, run.last_digest) = (entry.last_seq(), entry.digest()),
                None => runs.push(Gap {
                    first_seq: entry.first_seq(),
                    last_seq: entry.last_seq(),
                    prev_digest: entry.prev_digest(),
                    last_digest: entry.digest(),
                }),
            }
            goes_on = true;
        }
        let known: Vec<Gap> = self
            .entries
            .iter()
            .filter_map(|entry| match entry {
                Entry::Gap(gap) => Some(*gap),
                Entry::Record(_) => None,
            })
            .collect();
        if let Some(dir) = &self.dir {
            for run in runs.iter().filter(|run| !known.contains(run)) {
                write_durable(&file_of(dir, run.first_seq, GAP), run)?;
            }
        }

        let mut reclaimed = Reclaimed::default();
        self.entries.retain(|entry| {
            let stays = !goes(entry);
            if let (Entry::Record(record), false) = (entry, stays) {
                reclaimed.records += 1;
                reclaimed.bytes += record.signed_envelope_cbor.len();
            }
            stays
        });
        self.entries.extend(runs.iter().copied().map(Entry::Gap));
        self.entries.sort_by_key(Entry::first_seq);

        if let Some(dir) = &self.dir {
            for run in &runs {
                for &seq in seqs.range(run.first_seq..=run.last_seq) {
                    delete(&file_of(dir, seq, RECORD))?;
                }
            }
            for gap in known.iter().filter(|gap| !runs.iter().any(|run| run.first_seq == gap.first_seq)) {
                delete(&file_of(dir, gap.first_seq, GAP))?;
            }
        }
        Ok(reclaimed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use fabric_schema::identity::HostId;

    fn audit(seq: u64) -> LedgerAuditEntry {
        LedgerAuditEntry {
            seq,
            kind: "test".into(),
            actor_a: HostId([1; 32]),
            actor_b: HostId([2; 32]),
            units_delta: 0,
            requeue_waive: false,
            recorded_at_boot: BootTime::from_millis(seq),
        }
    }

    fn append(wal: &mut Wal, byte: u8) -> u64 {
        wal.append(BootTime::from_millis(u64::from(byte)), vec![byte; 10], audit).unwrap().seq
    }

    fn fill(mut wal: Wal, records: u8) -> Wal {
        for byte in 1..=records {
            assert_eq!(append(&mut wal, byte), u64::from(byte));
        }
        wal
    }

    fn log(records: u8) -> Wal {
        fill(Wal::default(), records)
    }

    fn seqs(wal: &Wal) -> Vec<u64> {
        wal.records().map(|record| record.seq).collect()
    }

    fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        let entries = fs::read_dir(dir).unwrap().map(|entry| entry.unwrap());
        entries.map(|e| (e.file_name().into_string().unwrap(), fs::read(e.path()).unwrap())).collect()
    }

    fn opened(dir: &Path) -> Wal {
        let (wal, audit) = Wal::open(dir).unwrap();
        assert_eq!(audit.iter().map(|entry| entry.seq).collect::<Vec<_>>(), seqs(&wal));
        wal
    }

    #[test]
    fn the_links_stay_whole_over_what_is_reclaimed() {
        let dir = tempfile::tempdir().unwrap();
        for mut wal in [log(6), fill(opened(dir.path()), 6)] {
            assert_eq!(wal.reclaim(&[2, 4].into()).unwrap(), Reclaimed { records: 2, bytes: 20 });
            assert_eq!((seqs(&wal), wal.verify().unwrap()), (vec![1, 3, 5, 6], 4));
            // The runs meet and become one.
            assert_eq!(wal.reclaim(&[2, 3, 6].into()).unwrap(), Reclaimed { records: 2, bytes: 20 });
            assert_eq!(wal.entries.len(), 4);
            assert_eq!((seqs(&wal), wal.verify().unwrap()), (vec![1, 5], 2));
            assert_eq!(append(&mut wal, 9), 7);
            assert_eq!((seqs(&wal), wal.verify().unwrap()), (vec![1, 5, 7], 3));
            assert_eq!((wal.record(5).unwrap().seq, wal.record(2), wal.record(3)), (5, None, None));
        }
        let mut again = opened(dir.path());
        assert_eq!((seqs(&again), again.verify().unwrap()), (vec![1, 5, 7], 3));
        // One file for each entry, whatever was there before.
        assert_eq!(files(dir.path()).len(), 5);
        assert_eq!(append(&mut again, 1), 8);
    }

    /// A crash in a reclaim leaves the file of each run that it had written, and any part of what those cover.
    #[test]
    fn a_reclaim_that_a_crash_ended_is_done_or_not() {
        for (earlier, reclaimed) in [(vec![], vec![2, 3]), (vec![2, 4], vec![3, 5]), (vec![3], vec![1, 2, 4, 6])] {
            let dir = tempfile::tempdir().unwrap();
            let mut wal = fill(opened(dir.path()), 6);
            wal.reclaim(&earlier.into_iter().collect()).unwrap();
            let before = files(dir.path());
            let left_before = seqs(&wal);
            wal.reclaim(&reclaimed.iter().copied().collect()).unwrap();
            let after = files(dir.path());
            let left_after = seqs(&wal);
            let written: Vec<_> = after.iter().filter(|(name, bytes)| before.get(*name) != Some(bytes)).collect();
            let deleted: Vec<_> = before.iter().filter(|(name, _)| !after.contains_key(*name)).collect();
            let mut states = 0;
            for new in 0..=written.len() {
                // Nothing is deleted before every run is written.
                let subsets = if new == written.len() { 1 << deleted.len() } else { 1 };
                for gone in 0..subsets {
                    let crashed = tempfile::tempdir().unwrap();
                    let mut state = before.clone();
                    state.extend(written[..new].iter().map(|(name, bytes)| ((*name).clone(), (*bytes).clone())));
                    for (at, (name, _)) in deleted.iter().enumerate() {
                        if gone & (1 << at) != 0 {
                            state.remove(*name);
                        }
                    }
                    state.insert("00000000000000000009.tmp".into(), vec![0]);
                    for (name, bytes) in &state {
                        fs::write(crashed.path().join(name), bytes).unwrap();
                    }
                    let left = seqs(&opened(crashed.path()));
                    if new == written.len() {
                        assert_eq!(left, left_after);
                        assert_eq!(files(crashed.path()), after);
                    } else {
                        assert!(left.iter().all(|seq| left_before.contains(seq)));
                        assert!(left_after.iter().all(|seq| left.contains(seq)));
                    }
                    states += 1;
                }
            }
            assert!(states > 2);
        }
    }

    #[test]
    fn a_log_with_a_damaged_or_missing_file_is_not_opened() {
        type Damage = fn(&Path);
        let damage: [Damage; 5] = [
            |dir| fs::remove_file(file_of(dir, 1, RECORD)).unwrap(),
            |dir| fs::remove_file(file_of(dir, 3, RECORD)).unwrap(),
            |dir| fs::remove_file(file_of(dir, 2, GAP)).unwrap(),
            |dir| fs::write(file_of(dir, 3, RECORD), [0xa1]).unwrap(),
            |dir| {
                let mut stored: Stored = read(&file_of(dir, 3, RECORD)).unwrap();
                stored.record.signed_envelope_cbor[0] ^= 1;
                write_durable(&file_of(dir, 3, RECORD), &stored).unwrap();
            },
        ];
        for damage in damage {
            let dir = tempfile::tempdir().unwrap();
            fill(opened(dir.path()), 4).reclaim(&[2].into()).unwrap();
            damage(dir.path());
            assert!(Wal::open(dir.path()).is_err());
        }
    }

    #[test]
    fn a_change_to_any_entry_breaks_a_link() {
        let alter: [fn(&mut Wal); 5] = [
            |wal| match &mut wal.entries[0] {
                Entry::Record(record) => record.signed_envelope_cbor[0] ^= 1,
                Entry::Gap(_) => unreachable!("the first record is kept"),
            },
            |wal| match &mut wal.entries[1] {
                Entry::Gap(gap) => gap.last_digest.0[0] ^= 1,
                Entry::Record(_) => unreachable!("the second record is reclaimed"),
            },
            |wal| match &mut wal.entries[1] {
                Entry::Gap(gap) => gap.prev_digest.0[0] ^= 1,
                Entry::Record(_) => unreachable!("the second record is reclaimed"),
            },
            |wal| match &mut wal.entries[1] {
                Entry::Gap(gap) => gap.last_seq += 1,
                Entry::Record(_) => unreachable!("the second record is reclaimed"),
            },
            |wal| {
                wal.entries.remove(1);
            },
        ];
        for alter in alter {
            let mut wal = log(4);
            wal.reclaim(&[2].into()).unwrap();
            alter(&mut wal);
            assert!(wal.verify().is_err());
            assert!(wal.reclaim(&[3].into()).is_err());
            assert!(seqs(&wal).contains(&3), "a refused reclaim removes nothing");
        }
    }
}
