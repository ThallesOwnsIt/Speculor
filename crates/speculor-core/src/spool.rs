//! Durable, bounded FIFO spool for records awaiting delivery.
//!
//! Ported from the legacy `storage::EventStore` (redb). Changes:
//! - sequence numbers are persisted and never restart. The legacy store
//!   derived the next id from the last key, so it restarted at 1 after a full
//!   drain and broke server-side idempotency;
//! - limits are enforced inside the append transaction against a tracked
//!   payload-byte counter. The legacy store compared the *file* size, but redb
//!   files never shrink, so once the file had grown it kept pruning 10% of the
//!   spool on every check until it was empty;
//! - the drop counter is persisted, so drops survive restarts and can be
//!   reported;
//! - payloads are opaque bytes; encoding is the caller's concern;
//! - the file is created owner-only (`0600`, parent `0700`).
//!
//! Every operation is synchronous and fsyncs on commit. Call it from a
//! blocking context (a dedicated thread or `spawn_blocking`), never directly
//! on an async executor thread.

use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, Table, TableDefinition,
};

const RECORDS: TableDefinition<u64, &[u8]> = TableDefinition::new("records");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

const NEXT_SEQ: &str = "next_seq";
const STORED_BYTES: &str = "stored_bytes";
const DROPPED_TOTAL: &str = "dropped_total";

/// Once a limit is exceeded, the oldest records are dropped until usage is
/// back under this share of every limit, so pruning does not run again on
/// each following append.
const LOW_WATERMARK_PERCENT: u64 = 90;

/// Upper bounds for the spool. Exceeding either drops the oldest records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_records: u64,
    /// Sum of payload sizes, not file size.
    pub max_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub payload: Vec<u8>,
}

/// Result of a successful append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    pub first_seq: u64,
    pub last_seq: u64,
    /// Oldest records dropped to respect the limits. Non-zero means data loss
    /// the caller should surface.
    pub dropped: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub records: u64,
    pub stored_bytes: u64,
    pub dropped_total: u64,
    pub next_seq: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum SpoolError {
    #[error("spool storage error: {0}")]
    Storage(#[from] redb::Error),
    #[error("spool i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid spool limits: {0}")]
    InvalidLimits(&'static str),
    #[error("record of {size} bytes exceeds the spool limit of {limit} bytes")]
    RecordTooLarge { size: u64, limit: u64 },
}

/// Maps any redb error type into [`SpoolError`].
fn db<T, E: Into<redb::Error>>(r: Result<T, E>) -> Result<T, SpoolError> {
    r.map_err(|e| SpoolError::Storage(e.into()))
}

#[derive(Debug)]
pub struct Spool {
    db: Database,
    limits: Limits,
}

impl Spool {
    /// Opens (or creates) the spool at `path`. Fails if another process holds it.
    pub fn open(path: &Path, limits: Limits) -> Result<Self, SpoolError> {
        if limits.max_records == 0 {
            return Err(SpoolError::InvalidLimits("max_records must be at least 1"));
        }
        if limits.max_bytes == 0 {
            return Err(SpoolError::InvalidLimits("max_bytes must be at least 1"));
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        // Pre-create owner-only; redb then opens the existing file.
        drop(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)?,
        );
        std::fs::set_permissions(path, Permissions::from_mode(0o600))?;

        let database = db(Database::create(path))?;
        let txn = db(database.begin_write())?;
        db(txn.open_table(RECORDS))?;
        db(txn.open_table(META))?;
        db(txn.commit())?;
        Ok(Self {
            db: database,
            limits,
        })
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Appends one record.
    pub fn append(&self, payload: &[u8]) -> Result<Appended, SpoolError> {
        self.append_nonempty(&[payload])
    }

    /// Appends records in one transaction (one fsync). Returns `None` for an
    /// empty batch.
    pub fn append_batch<P: AsRef<[u8]>>(
        &self,
        payloads: &[P],
    ) -> Result<Option<Appended>, SpoolError> {
        if payloads.is_empty() {
            return Ok(None);
        }
        self.append_nonempty(payloads).map(Some)
    }

    fn append_nonempty<P: AsRef<[u8]>>(&self, payloads: &[P]) -> Result<Appended, SpoolError> {
        debug_assert!(!payloads.is_empty());
        for p in payloads {
            let size = p.as_ref().len() as u64;
            if size > self.limits.max_bytes {
                return Err(SpoolError::RecordTooLarge {
                    size,
                    limit: self.limits.max_bytes,
                });
            }
        }

        let txn = db(self.db.begin_write())?;
        let appended = {
            let mut meta = db(txn.open_table(META))?;
            let mut records = db(txn.open_table(RECORDS))?;

            let mut next = meta_get(&meta, NEXT_SEQ)?.unwrap_or(1);
            let mut bytes = meta_get(&meta, STORED_BYTES)?.unwrap_or(0);
            let first_seq = next;
            for p in payloads {
                let p = p.as_ref();
                db(records.insert(next, p))?;
                bytes += p.len() as u64;
                next += 1;
            }

            let dropped = prune(&mut records, &mut bytes, self.limits)?;
            if dropped > 0 {
                let total = meta_get(&meta, DROPPED_TOTAL)?.unwrap_or(0) + dropped;
                db(meta.insert(DROPPED_TOTAL, total))?;
            }
            db(meta.insert(NEXT_SEQ, next))?;
            db(meta.insert(STORED_BYTES, bytes))?;

            Appended {
                first_seq,
                last_seq: next - 1,
                dropped,
            }
        };
        db(txn.commit())?;
        Ok(appended)
    }

    /// Up to `limit` oldest records, without removing them.
    pub fn peek(&self, limit: usize) -> Result<Vec<Record>, SpoolError> {
        let txn = db(self.db.begin_read())?;
        let records = db(txn.open_table(RECORDS))?;
        let mut out = Vec::with_capacity(limit.min(1024));
        for entry in db(records.range(..))?.take(limit) {
            let (seq, payload) = db(entry)?;
            out.push(Record {
                seq: seq.value(),
                payload: payload.value().to_vec(),
            });
        }
        Ok(out)
    }

    /// Removes every record with `seq <= through` (delivery confirmed).
    /// Returns how many were removed.
    pub fn ack_through(&self, through: u64) -> Result<u64, SpoolError> {
        let txn = db(self.db.begin_write())?;
        let removed = {
            let mut meta = db(txn.open_table(META))?;
            let mut records = db(txn.open_table(RECORDS))?;
            let mut removed = 0u64;
            let mut freed = 0u64;
            for entry in db(records.extract_if(..=through, |_, _| true))? {
                let (_, payload) = db(entry)?;
                freed += payload.value().len() as u64;
                removed += 1;
            }
            if removed > 0 {
                let bytes = meta_get(&meta, STORED_BYTES)?.unwrap_or(0);
                db(meta.insert(STORED_BYTES, bytes.saturating_sub(freed)))?;
            }
            removed
        };
        db(txn.commit())?;
        Ok(removed)
    }

    pub fn stats(&self) -> Result<Stats, SpoolError> {
        let txn = db(self.db.begin_read())?;
        let records = db(txn.open_table(RECORDS))?;
        let meta = db(txn.open_table(META))?;
        Ok(Stats {
            records: db(records.len())?,
            stored_bytes: meta_get(&meta, STORED_BYTES)?.unwrap_or(0),
            dropped_total: meta_get(&meta, DROPPED_TOTAL)?.unwrap_or(0),
            next_seq: meta_get(&meta, NEXT_SEQ)?.unwrap_or(1),
        })
    }
}

fn meta_get<T: ReadableTable<&'static str, u64>>(
    meta: &T,
    key: &str,
) -> Result<Option<u64>, SpoolError> {
    Ok(db(meta.get(key))?.map(|v| v.value()))
}

/// Drops the oldest records until usage is under the low watermark. The newest
/// record is never dropped (a single record always fits, see `RecordTooLarge`).
fn prune(
    records: &mut Table<u64, &[u8]>,
    bytes: &mut u64,
    limits: Limits,
) -> Result<u64, SpoolError> {
    let mut count = db(records.len())?;
    if count <= limits.max_records && *bytes <= limits.max_bytes {
        return Ok(0);
    }
    let target_records = (limits.max_records * LOW_WATERMARK_PERCENT / 100).max(1);
    let target_bytes = limits.max_bytes * LOW_WATERMARK_PERCENT / 100;

    let mut dropped = 0;
    while count > 1 && (count > target_records || *bytes > target_bytes) {
        let size = match db(records.pop_first())? {
            Some((_, payload)) => payload.value().len() as u64,
            None => break,
        };
        *bytes = bytes.saturating_sub(size);
        count -= 1;
        dropped += 1;
    }
    Ok(dropped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const ROOMY: Limits = Limits {
        max_records: 1_000,
        max_bytes: 1 << 20,
    };

    fn open_in(dir: &tempfile::TempDir, limits: Limits) -> (Spool, std::path::PathBuf) {
        let path = dir.path().join("spool/records.redb");
        (Spool::open(&path, limits).unwrap(), path)
    }

    fn seqs(records: &[Record]) -> Vec<u64> {
        records.iter().map(|r| r.seq).collect()
    }

    #[test]
    fn creates_owner_only_files() {
        let dir = tempfile::tempdir().unwrap();
        let (_spool, path) = open_in(&dir, ROOMY);
        let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(
            dir_mode & 0o077,
            0,
            "parent dir must not be group/world accessible"
        );
    }

    #[test]
    fn assigns_increasing_sequence_numbers() {
        let dir = tempfile::tempdir().unwrap();
        let (spool, _) = open_in(&dir, ROOMY);
        assert_eq!(spool.append(b"a").unwrap().first_seq, 1);
        assert_eq!(spool.append(b"b").unwrap().first_seq, 2);
        let batch = spool.append_batch(&[b"c", b"d", b"e"]).unwrap().unwrap();
        assert_eq!((batch.first_seq, batch.last_seq, batch.dropped), (3, 5, 0));
    }

    #[test]
    fn empty_batch_is_a_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let (spool, _) = open_in(&dir, ROOMY);
        let empty: [&[u8]; 0] = [];
        assert_eq!(spool.append_batch(&empty).unwrap(), None);
        assert_eq!(spool.stats().unwrap().next_seq, 1);
    }

    #[test]
    fn peek_returns_oldest_first_without_removing() {
        let dir = tempfile::tempdir().unwrap();
        let (spool, _) = open_in(&dir, ROOMY);
        assert!(spool.peek(10).unwrap().is_empty());
        spool
            .append_batch(&[&b"one"[..], b"two", b"three"])
            .unwrap();
        let first_two = spool.peek(2).unwrap();
        assert_eq!(seqs(&first_two), [1, 2]);
        assert_eq!(first_two[0].payload, b"one");
        assert_eq!(spool.stats().unwrap().records, 3);
    }

    #[test]
    fn ack_removes_through_the_given_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let (spool, _) = open_in(&dir, ROOMY);
        spool
            .append_batch(&[&b"1"[..], b"22", b"333", b"4444"])
            .unwrap();
        assert_eq!(spool.ack_through(0).unwrap(), 0);
        assert_eq!(spool.ack_through(2).unwrap(), 2);
        assert_eq!(seqs(&spool.peek(10).unwrap()), [3, 4]);
        assert_eq!(spool.stats().unwrap().stored_bytes, 7);
    }

    #[test]
    fn sequence_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = {
            let (spool, path) = open_in(&dir, ROOMY);
            spool.append_batch(&[b"a", b"b", b"c"]).unwrap();
            path
        };
        let spool = Spool::open(&path, ROOMY).unwrap();
        assert_eq!(spool.append(b"d").unwrap().first_seq, 4);
    }

    /// Regression: the legacy store restarted ids at 1 after a full drain.
    #[test]
    fn sequence_never_restarts_after_full_drain() {
        let dir = tempfile::tempdir().unwrap();
        let path = {
            let (spool, path) = open_in(&dir, ROOMY);
            spool.append_batch(&[b"a", b"b", b"c"]).unwrap();
            spool.ack_through(3).unwrap();
            assert_eq!(spool.stats().unwrap().records, 0);
            path
        };
        let spool = Spool::open(&path, ROOMY).unwrap();
        assert_eq!(spool.append(b"d").unwrap().first_seq, 4);
    }

    #[test]
    fn prunes_oldest_to_low_watermark_on_record_limit() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_records: 10,
            max_bytes: 1 << 20,
        };
        let (spool, path) = open_in(&dir, limits);
        let payloads: Vec<Vec<u8>> = (0..10).map(|i| vec![i; 4]).collect();
        assert_eq!(spool.append_batch(&payloads).unwrap().unwrap().dropped, 0);

        let appended = spool.append(b"11th").unwrap();
        assert_eq!(appended.dropped, 2, "11 records pruned down to 90% of 10");
        let left = spool.peek(100).unwrap();
        assert_eq!(seqs(&left), (3..=11).collect::<Vec<_>>());

        drop(spool);
        let reopened = Spool::open(&path, limits).unwrap();
        assert_eq!(reopened.stats().unwrap().dropped_total, 2);
    }

    /// Regression: the legacy size check used the file size, which never
    /// shrinks, so pruning repeated on every check once the file had grown.
    #[test]
    fn byte_limit_uses_payload_bytes_and_stops_pruning_once_under() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_records: 1_000,
            max_bytes: 1_000,
        };
        let (spool, _) = open_in(&dir, limits);
        let hundred = vec![7u8; 100];
        let batch: Vec<&[u8]> = (0..10).map(|_| hundred.as_slice()).collect();
        assert_eq!(spool.append_batch(&batch).unwrap().unwrap().dropped, 0);

        let over = spool.append(&hundred).unwrap();
        assert_eq!(over.dropped, 2, "1100 bytes pruned to <= 900");
        assert_eq!(spool.stats().unwrap().stored_bytes, 900);

        let small = spool.append(b"tiny").unwrap();
        assert_eq!(
            small.dropped, 0,
            "must not keep pruning once under the limit"
        );
    }

    #[test]
    fn newest_record_is_never_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_records: 1_000,
            max_bytes: 100,
        };
        let (spool, _) = open_in(&dir, limits);
        spool.append(&[1u8; 10]).unwrap();
        let big = spool.append(&[2u8; 95]).unwrap();
        assert_eq!(big.dropped, 1);
        let left = spool.peek(10).unwrap();
        assert_eq!(seqs(&left), [2]);
        assert_eq!(left[0].payload.len(), 95);
    }

    #[test]
    fn rejects_records_larger_than_the_byte_limit() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_records: 10,
            max_bytes: 8,
        };
        let (spool, _) = open_in(&dir, limits);
        let err = spool.append(b"123456789").unwrap_err();
        assert!(
            matches!(err, SpoolError::RecordTooLarge { size: 9, limit: 8 }),
            "{err}"
        );
        assert_eq!(
            spool.stats().unwrap().next_seq,
            1,
            "rejected batch must not consume a sequence"
        );
    }

    #[test]
    fn rejects_zero_limits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.redb");
        for limits in [
            Limits {
                max_records: 0,
                max_bytes: 1,
            },
            Limits {
                max_records: 1,
                max_bytes: 0,
            },
        ] {
            assert!(matches!(
                Spool::open(&path, limits),
                Err(SpoolError::InvalidLimits(_))
            ));
        }
    }

    #[test]
    fn byte_accounting_matches_contents_after_mixed_operations() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_records: 5,
            max_bytes: 1 << 20,
        };
        let (spool, _) = open_in(&dir, limits);
        for i in 0..20u8 {
            spool.append(&vec![i; usize::from(i) + 1]).unwrap();
            if i % 3 == 0 {
                let oldest = spool.peek(1).unwrap()[0].seq;
                spool.ack_through(oldest).unwrap();
            }
        }
        let actual: u64 = spool
            .peek(100)
            .unwrap()
            .iter()
            .map(|r| r.payload.len() as u64)
            .sum();
        assert_eq!(spool.stats().unwrap().stored_bytes, actual);
    }

    #[test]
    fn a_second_open_of_the_same_file_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (_spool, path) = open_in(&dir, ROOMY);
        assert!(Spool::open(&path, ROOMY).is_err());
    }
}
