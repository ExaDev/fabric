//! The log of a ledger: records that each link to the one before, and in place of those that were reclaimed only the digests that keep the links whole.

use std::collections::BTreeSet;

use fabric_schema::clock::BootTime;
use fabric_schema::cose::LedgerLogRecord;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};

/// What a reclaim removed from the log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reclaimed {
    pub records: usize,
    /// The bytes of the signed envelopes in them.
    pub bytes: usize,
}

/// A run of records that were reclaimed.
#[derive(Debug, Clone, Copy)]
struct Gap {
    last_seq: u64,
    /// The digest of the record before the run.
    prev_digest: Digest32,
    /// The digest of the last record of the run.
    last_digest: Digest32,
}

#[derive(Debug)]
enum Entry {
    Record(LedgerLogRecord),
    Gap(Gap),
}

impl Entry {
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
pub(crate) struct Wal(Vec<Entry>);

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

impl Wal {
    /// Returns the number of the record.
    pub(crate) fn append(&mut self, recorded_at_boot: BootTime, signed_envelope_cbor: Vec<u8>) -> u64 {
        let (seq, prev_record_digest) =
            self.0.last().map_or((1, LOG_START), |last| (last.last_seq() + 1, last.digest()));
        self.0.push(Entry::Record(LedgerLogRecord {
            seq,
            recorded_at_boot,
            prev_record_digest,
            signed_envelope_cbor,
        }));
        seq
    }

    pub(crate) fn records(&self) -> Vec<LedgerLogRecord> {
        let records = self.0.iter().filter_map(|entry| match entry {
            Entry::Record(record) => Some(record.clone()),
            Entry::Gap(_) => None,
        });
        records.collect()
    }

    /// Check every link. Returns how many records there are.
    pub(crate) fn verify(&self) -> FabricResult<usize> {
        let mut expected_prev = LOG_START;
        let mut records = 0;
        for entry in &self.0 {
            if entry.prev_digest() != expected_prev {
                return Err(FabricError::InvalidState(format!(
                    "WAL prev_record_digest mismatch at seq {}",
                    entry.last_seq()
                )));
            }
            expected_prev = entry.digest();
            records += usize::from(matches!(entry, Entry::Record(_)));
        }
        Ok(records)
    }

    /// Remove the records numbered in `seqs`. Fails without a change if a link is broken, because the digests that replace the records would hide it.
    pub(crate) fn reclaim(&mut self, seqs: &BTreeSet<u64>) -> FabricResult<Reclaimed> {
        self.verify()?;
        let mut reclaimed = Reclaimed::default();
        let mut kept: Vec<Entry> = Vec::with_capacity(self.0.len());
        for entry in std::mem::take(&mut self.0) {
            let gap = match entry {
                Entry::Record(record) if seqs.contains(&record.seq) => {
                    reclaimed.records += 1;
                    reclaimed.bytes += record.signed_envelope_cbor.len();
                    Gap {
                        last_seq: record.seq,
                        prev_digest: record.prev_record_digest,
                        last_digest: digest_of(&record),
                    }
                }
                Entry::Gap(gap) => gap,
                record => {
                    kept.push(record);
                    continue;
                }
            };
            if let Some(Entry::Gap(before)) = kept.last_mut() {
                before.last_seq = gap.last_seq;
                before.last_digest = gap.last_digest;
            } else {
                kept.push(Entry::Gap(gap));
            }
        }
        self.0 = kept;
        Ok(reclaimed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(records: u8) -> Wal {
        let mut wal = Wal::default();
        for byte in 1..=records {
            assert_eq!(wal.append(BootTime::from_millis(u64::from(byte)), vec![byte; 10]), u64::from(byte));
        }
        wal
    }

    fn seqs(wal: &Wal) -> Vec<u64> {
        wal.records().iter().map(|record| record.seq).collect()
    }

    #[test]
    fn the_links_stay_whole_over_what_is_reclaimed() {
        let mut wal = log(6);
        assert_eq!(wal.reclaim(&[2, 4].into()).unwrap(), Reclaimed { records: 2, bytes: 20 });
        assert_eq!((seqs(&wal), wal.verify().unwrap()), (vec![1, 3, 5, 6], 4));
        // The runs meet and become one.
        assert_eq!(wal.reclaim(&[2, 3, 6].into()).unwrap(), Reclaimed { records: 2, bytes: 20 });
        assert_eq!(wal.0.len(), 4);
        assert_eq!((seqs(&wal), wal.verify().unwrap()), (vec![1, 5], 2));
        assert_eq!(wal.append(BootTime::from_millis(9), vec![9]), 7);
        assert_eq!((seqs(&wal), wal.verify().unwrap()), (vec![1, 5, 7], 3));
    }

    #[test]
    fn a_change_to_any_entry_breaks_a_link() {
        let alter: [fn(&mut Wal); 4] = [
            |wal| match &mut wal.0[0] {
                Entry::Record(record) => record.signed_envelope_cbor[0] ^= 1,
                Entry::Gap(_) => unreachable!("the first record is kept"),
            },
            |wal| match &mut wal.0[1] {
                Entry::Gap(gap) => gap.last_digest.0[0] ^= 1,
                Entry::Record(_) => unreachable!("the second record is reclaimed"),
            },
            |wal| match &mut wal.0[1] {
                Entry::Gap(gap) => gap.prev_digest.0[0] ^= 1,
                Entry::Record(_) => unreachable!("the second record is reclaimed"),
            },
            |wal| {
                wal.0.remove(1);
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
