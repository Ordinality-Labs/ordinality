//! M2's Operation_Log file, `.ord/oplog` (M2 Requirement 4).
//!
//! One file of frames, shared with M1's file log ([`super::frames`]): each
//! frame body is a [`StoredRecord`] whose payload is a `pqvcs/localop/v1`
//! Local_Operation_Record. Appends are durable on return. Opening applies M1's
//! recovery rules with the strict tail rule ([`super::frames`]): a torn or
//! zero-filled tail no longer than one maximum frame goes to a sidecar
//! `<log>.discarded-<unix-ms>-<offset>`, synced before the log is truncated;
//! a damaged frame before the end, a tail longer than one maximum frame, and
//! a tail that hides a frame with a valid CRC32C are all
//! [`KernelError::Corrupt`] for the first damaged frame, with nothing changed.
//!
//! The Operation_Log is the commit point for every M2 command, which is why
//! it never cuts off a record that may have been acknowledged.
//!
//! [`OpLogFile::open_read_only`] is for readers holding only the shared
//! repository lock: it reads the same records with the same tail rule, but
//! never creates, writes or truncates the file, and leaves an accepted tail
//! for the next writer to recover.
//!
//! Opening doesn't verify signatures; `ord verify` does.

use std::fs::File;
use std::path::Path;

use super::frames::{self, AppendState, Frame, OpenReport, ReadReport, TailRule, FRAME_OVERHEAD};
use crate::encoding::Canonical;
use crate::error::KernelError;
use crate::record::{LocalOperationRecord, StoredRecord};

/// The longest Stored_Record an Operation_Log frame holds: 64 KiB. A
/// composite Operation is about 6 KB.
pub const MAX_OP_RECORD: usize = 64 * 1024;

/// The longest tail the strict rule accepts: one maximum frame.
const MAX_TAIL: u64 = (MAX_OP_RECORD as u64) + FRAME_OVERHEAD;

/// Canonical prefix of every `StoredRecord` frame body (`DomainTag::STORED_RECORD` + NUL).
const STORED_RECORD_PREFIX: &[u8] = b"pqvcs/storedrecord/v1\0";

/// Strict tail rule for the Operation_Log: at most one maximum frame and no
/// hidden `StoredRecord` frame with a valid CRC32C.
const STRICT_TAIL_RULE: TailRule = TailRule::Strict {
    max_tail: MAX_TAIL,
    body_prefix: STORED_RECORD_PREFIX,
};

/// An open Operation_Log, with every record read into memory.
#[derive(Debug)]
pub struct OpLogFile {
    /// `None` when opened read-only.
    file: Option<File>,
    frames: Vec<Frame>,
    /// Where the next frame goes: the end of the last acknowledged frame.
    end: u64,
    append_state: AppendState,
    records: Vec<StoredRecord>,
}

/// The good prefix of an Operation_Log scanned for an audit without write access.
#[derive(Debug)]
pub struct OpLogPrefix {
    records: Vec<StoredRecord>,
    report: ReadReport,
    corruption: Option<u64>,
}

impl OpLogPrefix {
    /// Every good record before the first corruption boundary.
    pub fn records(&self) -> &[StoredRecord] {
        &self.records
    }

    /// The accepted tail left in place.
    pub fn report(&self) -> &ReadReport {
        &self.report
    }

    /// The first damaged frame, if the scan hit one.
    pub fn corruption(&self) -> Option<u64> {
        self.corruption
    }

    /// The byte offset immediately after the last valid frame in the scanned prefix.
    pub fn valid_prefix_bytes(&self) -> u64 {
        self.report.unrecovered_tail_offset
    }
}

/// `body` as a Stored_Record and the well-formed Local_Operation_Record it
/// holds, with the payload decoded once and the header algorithm checked
/// against the signature's, or `None`.
fn decode_operation_parts(body: &[u8]) -> Option<(StoredRecord, LocalOperationRecord)> {
    let stored = StoredRecord::decode(body).ok()?;
    let payload = stored
        .decode_signed_payload::<LocalOperationRecord>()
        .ok()?;
    Some((stored, payload.record))
}

/// `body` as a Stored_Record holding a well-formed Local_Operation_Record
/// payload whose header algorithm is the signature's, or `None`.
fn decode_operation(body: &[u8]) -> Option<StoredRecord> {
    decode_operation_parts(body).map(|(stored, _)| stored)
}

fn split_operation_parts(
    bodies: Vec<(StoredRecord, LocalOperationRecord)>,
) -> (Vec<StoredRecord>, Vec<LocalOperationRecord>) {
    let mut records = Vec::with_capacity(bodies.len());
    let mut operations = Vec::with_capacity(bodies.len());
    for (stored, operation) in bodies {
        records.push(stored);
        operations.push(operation);
    }
    (records, operations)
}

impl OpLogFile {
    /// Opens the Operation_Log at `path`, creating an empty one if there is
    /// none, and reads every record.
    ///
    /// - [`KernelError::Corrupt`] with the index of the first damaged frame:
    ///   one that fails its CRC32C or doesn't decode as a Stored_Record of a
    ///   Local_Operation_Record, unless it starts an accepted tail; or the
    ///   start of a tail the strict rule refuses. The file is left as it was
    ///   and no sidecar is made.
    /// - [`KernelError::Io`] if the file can't be opened, read or truncated,
    ///   or the sidecar can't be written. If the sidecar can't be written the
    ///   log is left as it was.
    pub fn open(path: impl AsRef<Path>) -> Result<(Self, OpenReport), KernelError> {
        let opened = frames::open(path.as_ref(), STRICT_TAIL_RULE, decode_operation)?;
        Ok((
            Self {
                file: Some(opened.file),
                frames: opened.frames,
                end: opened.end,
                append_state: AppendState::default(),
                records: opened.bodies,
            },
            opened.report,
        ))
    }

    /// [`open`](Self::open), also returning each accepted frame's decoded
    /// Local_Operation_Record in log order.
    ///
    /// The records are decoded once while the frames are scanned and checked,
    /// so a replaying caller does not decode them a second time or clone the
    /// stored payloads and signatures to inspect them. The returned operation
    /// at each position is the payload of the stored record at the same
    /// position. The recovery and corruption behavior is exactly [`open`]'s.
    pub fn open_with_operations(
        path: impl AsRef<Path>,
    ) -> Result<(Self, OpenReport, Vec<LocalOperationRecord>), KernelError> {
        let opened = frames::open(path.as_ref(), STRICT_TAIL_RULE, decode_operation_parts)?;
        let frames::Opened {
            file,
            frames,
            end,
            bodies,
            report,
        } = opened;
        let (records, operations) = split_operation_parts(bodies);
        Ok((
            Self {
                file: Some(file),
                frames,
                end,
                append_state: AppendState::default(),
                records,
            },
            report,
            operations,
        ))
    }

    /// Reads the existing Operation_Log at `path` without changing it: the
    /// same records [`open`](Self::open) would return, with the same
    /// [`KernelError::Corrupt`] cases. An accepted tail is left in the file
    /// and reported. [`KernelError::Io`] if the file is missing or can't be
    /// read; it is never created. The result refuses [`append`](Self::append).
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<(Self, ReadReport), KernelError> {
        let read = frames::read(path.as_ref(), STRICT_TAIL_RULE, decode_operation)?;
        Ok((
            Self {
                file: None,
                frames: Vec::new(),
                end: read.report.unrecovered_tail_offset,
                append_state: AppendState::default(),
                records: read.bodies,
            },
            read.report,
        ))
    }

    /// [`open_read_only`](Self::open_read_only), also returning each accepted
    /// frame's decoded Local_Operation_Record in log order.
    ///
    /// The records are decoded once while the frames are scanned and checked,
    /// so a replaying caller does not decode them a second time or clone the
    /// stored payloads and signatures to inspect them. The returned operation
    /// at each position is the payload of the stored record at the same
    /// position. The file is never created, written, copied or truncated.
    pub fn open_read_only_with_operations(
        path: impl AsRef<Path>,
    ) -> Result<(Self, ReadReport, Vec<LocalOperationRecord>), KernelError> {
        let read = frames::read(path.as_ref(), STRICT_TAIL_RULE, decode_operation_parts)?;
        let frames::ReadOnly { bodies, report } = read;
        let (records, operations) = split_operation_parts(bodies);
        Ok((
            Self {
                file: None,
                frames: Vec::new(),
                end: report.unrecovered_tail_offset,
                append_state: AppendState::default(),
                records,
            },
            report,
            operations,
        ))
    }

    /// Reads the existing Operation_Log at `path` without changing it, for an
    /// audit that needs the good prefix even where [`open_read_only`](Self::open_read_only)
    /// finds corruption. The ordinary read-only replay is used when it succeeds;
    /// when it fails with [`KernelError::Corrupt`], the result is the decoded
    /// prefix before that boundary, with the boundary in [`OpLogPrefix::corruption`].
    /// The file is never created, written, copied or truncated; an accepted tail
    /// is left for a writer holding the exclusive repository lock to recover.
    pub fn scan_read_only_prefix(path: impl AsRef<Path>) -> Result<OpLogPrefix, KernelError> {
        let path = path.as_ref();
        match Self::open_read_only(path) {
            Ok((log, report)) => Ok(OpLogPrefix {
                records: log.records,
                report,
                corruption: None,
            }),
            Err(KernelError::Corrupt { .. }) => {
                let read = frames::read_prefix(path, STRICT_TAIL_RULE, decode_operation)?;
                Ok(OpLogPrefix {
                    records: read.bodies,
                    report: read.report,
                    corruption: read.corruption,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Appends `record` and flushes it to stable storage before returning.
    ///
    /// [`KernelError::InvalidParams`], with the file unchanged, if the encoded
    /// record is longer than [`MAX_OP_RECORD`] (M2 Requirement 4.10), or if it
    /// isn't a Stored_Record of a Local_Operation_Record that [`open`](Self::open)
    /// would accept, or if the log was opened with
    /// [`open_read_only`](Self::open_read_only). If the write or the sync
    /// fails, the file is cut back to the last acknowledged frame and that
    /// rollback is flushed. If rollback cannot establish the prefix, the error
    /// is [`KernelError::AppendRollbackUncertain`], the in-memory log is
    /// unchanged, and further appends are refused with
    /// [`KernelError::AppendStateUncertain`] until the log is reopened.
    pub fn append(&mut self, record: &StoredRecord) -> Result<(), KernelError> {
        self.append_batch(std::slice::from_ref(record))
    }

    /// Appends every record in `records` as contiguous frames with a single
    /// write and a single `sync_data` flush before returning.
    ///
    /// Every record is encoded and validated before anything is written:
    /// [`KernelError::InvalidParams`], with the file and in-memory log
    /// unchanged, if any encoded record is longer than [`MAX_OP_RECORD`], if
    /// any record isn't a Stored_Record of a Local_Operation_Record that
    /// [`open`](Self::open) would accept, or if the log was opened with
    /// [`open_read_only`](Self::open_read_only). If the write or sync fails,
    /// the file is cut back to the pre-batch offset (`self.end`) and that
    /// rollback is flushed; a rollback failure poisons the log with
    /// [`KernelError::AppendRollbackUncertain`] and refuses further appends
    /// with [`KernelError::AppendStateUncertain`] until reopened.
    pub fn append_batch(&mut self, records: &[StoredRecord]) -> Result<(), KernelError> {
        let mut file = self.file.take().ok_or(KernelError::InvalidParams(
            "operation log is open read-only",
        ))?;
        let res = self.append_batch_with_io(&mut file, records);
        self.file = Some(file);
        res
    }

    fn append_batch_with_io(
        &mut self,
        io: &mut impl frames::AppendIo,
        records: &[StoredRecord],
    ) -> Result<(), KernelError> {
        let mut bodies = Vec::with_capacity(records.len());
        for record in records {
            let body = record.encode()?;
            if body.len() > MAX_OP_RECORD {
                return Err(KernelError::InvalidParams(
                    "operation record is longer than 64 KiB",
                ));
            }
            if decode_operation(&body).is_none() {
                return Err(KernelError::InvalidParams(
                    "not a stored local operation record",
                ));
            }
            bodies.push(body);
        }
        frames::append_batch(
            io,
            &mut self.frames,
            &mut self.end,
            &mut self.append_state,
            &bodies,
        )?;
        self.records.extend_from_slice(records);
        Ok(())
    }

    /// Every record, in the order appended.
    pub fn records(&self) -> &[StoredRecord] {
        &self.records
    }
}

#[cfg(test)]
mod backend_tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::crypto::{KeyId, Profile, SigAlgorithm, Signature, MLDSA87_SIGNATURE_LEN};
    use crate::hash::{HashAlgorithm, ObjectId};
    use crate::record::{op_type, Payload, SignedHeader};
    use crate::store::test_dir::TestDir;

    /// A Stored_Record of a strict-profile operation with fixed signature
    /// bytes; nothing here checks signatures.
    fn record(i: u8) -> StoredRecord {
        let payload = Payload {
            header: SignedHeader {
                profile: Profile::Strict,
                alg: SigAlgorithm::MlDsa87,
                component_key_ids: vec![KeyId([i; 48])],
            },
            record: LocalOperationRecord {
                operation_type: op_type::SNAPSHOT,
                repository: vec![7; 16],
                signer: KeyId([i; 48]),
                delegation: None,
                agent_run: None,
                previous: vec![i; 48],
                inputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, &[i])],
                outputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, &[i, 1])],
                client_time: u64::from(i),
            },
        };
        StoredRecord {
            payload: payload.encode().unwrap(),
            signature: Signature::new(SigAlgorithm::MlDsa87, vec![i; MLDSA87_SIGNATURE_LEN]),
        }
    }

    fn log_path(dir: &TestDir) -> PathBuf {
        dir.path().join("oplog")
    }

    #[cfg(unix)]
    #[test]
    fn oplog_open_and_read_refuse_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = TestDir::new("oplog-symlink");
        let path = log_path(&dir);
        let target = dir.path().join("regular-log");
        write_log(&target, 1);
        let before = fs::read(&target).unwrap();
        symlink(&target, &path).unwrap();
        assert!(matches!(OpLogFile::open(&path), Err(KernelError::Io(_))));
        assert!(matches!(
            OpLogFile::open_read_only(&path),
            Err(KernelError::Io(_))
        ));
        assert_eq!(fs::read(&target).unwrap(), before);
    }

    /// Writes `n` records and returns them with each frame's start offset.
    fn write_log(path: &Path, n: u8) -> (Vec<StoredRecord>, Vec<usize>) {
        let (mut log, report) = OpLogFile::open(path).unwrap();
        assert_eq!(report.discarded_tail_bytes, 0);
        let mut starts = Vec::new();
        let records: Vec<_> = (0..n).map(record).collect();
        for r in &records {
            starts.push(log.end as usize);
            log.append(r).unwrap();
        }
        assert_eq!(log.records(), records);
        (records, starts)
    }

    fn sidecars(dir: &TestDir) -> Vec<PathBuf> {
        fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("oplog.discarded-")
            })
            .collect()
    }

    fn corrupt_at(path: &Path) -> u64 {
        match OpLogFile::open(path) {
            Err(KernelError::Corrupt { index }) => index,
            other => panic!("expected corruption, got {:?}", other.map(|(l, _)| l)),
        }
    }

    #[test]
    fn open_with_operations_returns_matching_records_and_decoded_operations() {
        let dir = TestDir::new("oplog-decoded-operations");
        let path = log_path(&dir);
        let (records, _) = write_log(&path, 4);

        let (log, report, operations) = OpLogFile::open_with_operations(&path).unwrap();
        assert_eq!(report.discarded_tail_bytes, 0);
        assert_eq!(log.records(), records);
        assert_eq!(operations.len(), records.len());
        for (stored, operation) in records.iter().zip(&operations) {
            assert_eq!(
                *operation,
                stored
                    .decode_signed_payload::<LocalOperationRecord>()
                    .unwrap()
                    .record
            );
        }

        let (log, report, read_operations) =
            OpLogFile::open_read_only_with_operations(&path).unwrap();
        assert_eq!(report.unrecovered_tail_bytes, 0);
        assert_eq!(log.records(), records);
        assert_eq!(read_operations, operations);
    }

    #[test]
    fn reopen_returns_the_records_in_order() {
        let dir = TestDir::new("oplog-reopen");
        let path = log_path(&dir);
        let (records, _) = write_log(&path, 5);
        let (log, report) = OpLogFile::open(&path).unwrap();
        assert_eq!(report.discarded_tail_bytes, 0);
        assert_eq!(log.records(), records);
        // Frames are M1's: length, Stored_Record bytes, CRC32C.
        let mut expected = Vec::new();
        for r in &records {
            let body = r.encode().unwrap();
            expected.extend_from_slice(&(body.len() as u32).to_be_bytes());
            expected.extend_from_slice(&body);
            expected.extend_from_slice(&crc32c::crc32c(&body).to_be_bytes());
        }
        assert_eq!(fs::read(&path).unwrap(), expected);
    }

    #[test]
    fn a_torn_tail_goes_to_a_named_sidecar() {
        let dir = TestDir::new("oplog-torn");
        let path = log_path(&dir);
        let (records, starts) = write_log(&path, 3);
        let full = fs::read(&path).unwrap();
        let last = starts[2];
        for kept in [1, 4, 9, 100, full.len() - last - 1] {
            fs::write(&path, &full[..last + kept]).unwrap();
            let (log, report) = OpLogFile::open(&path).unwrap();
            assert_eq!(log.records(), &records[..2]);
            assert_eq!(report.discarded_tail_bytes, kept as u64);
            assert_eq!(report.discarded_tail_offset, last as u64);
            let sidecar = report.sidecar.unwrap();
            let name = sidecar.file_name().unwrap().to_string_lossy().into_owned();
            let (ms, at) = name
                .strip_prefix("oplog.discarded-")
                .unwrap()
                .split_once('-')
                .unwrap();
            assert!(ms.parse::<u64>().unwrap() > 1_600_000_000_000);
            assert_eq!(at.parse::<usize>().unwrap(), last);
            assert_eq!(fs::read(&sidecar).unwrap(), &full[last..last + kept]);
            assert_eq!(fs::read(&path).unwrap(), &full[..last]);
            fs::remove_file(sidecar).unwrap();
        }
    }

    #[test]
    fn a_zero_filled_tail_up_to_one_frame_goes_to_a_sidecar() {
        for zeros in [1usize, 8, 4096, MAX_TAIL as usize] {
            let dir = TestDir::new("oplog-zeros");
            let path = log_path(&dir);
            let (records, _) = write_log(&path, 2);
            let clean = fs::read(&path).unwrap();
            let mut bytes = clean.clone();
            bytes.resize(clean.len() + zeros, 0);
            fs::write(&path, &bytes).unwrap();
            let (log, report) = OpLogFile::open(&path).unwrap();
            assert_eq!(log.records(), records);
            assert_eq!(report.discarded_tail_bytes, zeros as u64);
            assert_eq!(fs::read(report.sidecar.unwrap()).unwrap(), vec![0; zeros]);
            assert_eq!(fs::read(&path).unwrap(), clean);
        }
    }

    #[test]
    fn a_tail_longer_than_one_frame_is_corrupt_and_changes_nothing() {
        for tail in [vec![0u8; MAX_TAIL as usize + 1], vec![0xab; 70_000]] {
            let dir = TestDir::new("oplog-long-tail");
            let path = log_path(&dir);
            write_log(&path, 2);
            let mut bytes = fs::read(&path).unwrap();
            bytes.extend_from_slice(&tail);
            fs::write(&path, &bytes).unwrap();
            assert_eq!(corrupt_at(&path), 2);
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert!(sidecars(&dir).is_empty());
        }
    }

    #[test]
    fn a_bad_middle_frame_is_reported_at_its_position() {
        let dir = TestDir::new("oplog-middle");
        let path = log_path(&dir);
        let (_, starts) = write_log(&path, 4);
        let full = fs::read(&path).unwrap();
        for at in (starts[1] + 4..starts[2]).step_by(97) {
            let mut bad = full.clone();
            bad[at] ^= 0x10;
            fs::write(&path, &bad).unwrap();
            assert_eq!(corrupt_at(&path), 1, "byte {at}");
            assert_eq!(fs::read(&path).unwrap(), bad);
            assert!(sidecars(&dir).is_empty());
        }
    }

    #[test]
    fn a_damaged_middle_length_prefix_is_reported_not_cut_off() {
        for prefix in [u32::MAX, 0x7fff_0000, 0x0000_ffff, 1] {
            let dir = TestDir::new("oplog-prefix");
            let path = log_path(&dir);
            let (_, starts) = write_log(&path, 4);
            let mut bad = fs::read(&path).unwrap();
            bad[starts[1]..starts[1] + 4].copy_from_slice(&prefix.to_be_bytes());
            fs::write(&path, &bad).unwrap();
            assert_eq!(corrupt_at(&path), 1, "prefix {prefix:#x}");
            assert_eq!(fs::read(&path).unwrap(), bad);
            assert!(sidecars(&dir).is_empty());
        }
    }

    #[test]
    fn a_good_crc_frame_that_is_not_an_operation_is_corrupt() {
        let dir = TestDir::new("oplog-not-op");
        let path = log_path(&dir);
        write_log(&path, 1);
        let mut bytes = fs::read(&path).unwrap();
        // A Stored_Record whose payload is not a localop.
        let other = StoredRecord {
            payload: b"pqvcs/delegation/v1\0".to_vec(),
            signature: Signature::new(SigAlgorithm::MlDsa87, vec![1]),
        }
        .encode()
        .unwrap();
        bytes.extend_from_slice(&(other.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&other);
        bytes.extend_from_slice(&crc32c::crc32c(&other).to_be_bytes());
        fs::write(&path, &bytes).unwrap();
        assert_eq!(corrupt_at(&path), 1);
        // Followed by zeros it is still corrupt: the zero tail hides nothing,
        // but the frame itself has a valid CRC.
        bytes.extend_from_slice(&[0; 64]);
        fs::write(&path, &bytes).unwrap();
        assert_eq!(corrupt_at(&path), 1);
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn failing_to_write_the_sidecar_leaves_the_log_unchanged() {
        let dir = TestDir::new("oplog-sidecar-fails");
        // The log's name fits the 255-byte limit; the sidecar's doesn't.
        let path = dir.path().join("o".repeat(240));
        write_log(&path, 2);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(&[0xab; 20]);
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(OpLogFile::open(&path), Err(KernelError::Io(_))));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn oversized_and_foreign_appends_are_refused() {
        let dir = TestDir::new("oplog-big");
        let path = log_path(&dir);
        let (mut log, _) = OpLogFile::open(&path).unwrap();
        log.append(&record(1)).unwrap();
        let before = fs::read(&path).unwrap();
        let mut big = record(2);
        let room = MAX_OP_RECORD - big.encode().unwrap().len();
        big.signature =
            Signature::new(SigAlgorithm::MlDsa87, vec![0; MLDSA87_SIGNATURE_LEN + room]);
        assert_eq!(big.encode().unwrap().len(), MAX_OP_RECORD);
        let mut bigger = big.clone();
        bigger.signature = Signature::new(
            SigAlgorithm::MlDsa87,
            vec![0; MLDSA87_SIGNATURE_LEN + room + 1],
        );
        assert!(matches!(
            log.append(&bigger),
            Err(KernelError::InvalidParams(_))
        ));
        let mut wrong_alg = record(3);
        wrong_alg.signature = Signature::new(SigAlgorithm::InterimMlDsa87EcdsaP384, vec![1]);
        assert!(matches!(
            log.append(&wrong_alg),
            Err(KernelError::InvalidParams(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(log.records().len(), 1);
        // A record of exactly 64 KiB is accepted and read back.
        log.append(&big).unwrap();
        drop(log);
        let (log, _) = OpLogFile::open(&path).unwrap();
        assert_eq!(log.records(), [record(1), big]);
    }

    fn corrupt_read_only_at(path: &Path) -> u64 {
        match OpLogFile::open_read_only(path) {
            Err(KernelError::Corrupt { index }) => index,
            other => panic!("expected corruption, got {:?}", other.map(|(l, _)| l)),
        }
    }

    #[test]
    fn read_only_open_returns_the_records_of_a_clean_log() {
        let dir = TestDir::new("oplog-ro-clean");
        let path = log_path(&dir);
        let (records, _) = write_log(&path, 3);
        let len = fs::metadata(&path).unwrap().len();
        let (log, report) = OpLogFile::open_read_only(&path).unwrap();
        assert_eq!(log.records(), records);
        assert_eq!(report.unrecovered_tail_bytes, 0);
        assert_eq!(report.unrecovered_tail_offset, len);
    }

    #[test]
    fn read_only_open_leaves_a_torn_tail_in_place() {
        let dir = TestDir::new("oplog-ro-torn");
        let path = log_path(&dir);
        let (records, starts) = write_log(&path, 3);
        let full = fs::read(&path).unwrap();
        let last = starts[2];
        for kept in [1, 9, full.len() - last - 1] {
            let torn = &full[..last + kept];
            fs::write(&path, torn).unwrap();
            let (log, report) = OpLogFile::open_read_only(&path).unwrap();
            assert_eq!(log.records(), &records[..2]);
            assert_eq!(report.unrecovered_tail_bytes, kept as u64);
            assert_eq!(report.unrecovered_tail_offset, last as u64);
            assert_eq!(fs::read(&path).unwrap(), torn);
            assert!(sidecars(&dir).is_empty());
        }
        // The next writer recovers it as before.
        let (log, report) = OpLogFile::open(&path).unwrap();
        assert_eq!(log.records(), &records[..2]);
        assert!(report.sidecar.is_some());
    }

    #[test]
    fn read_only_open_refuses_what_open_refuses_and_changes_nothing() {
        let dir = TestDir::new("oplog-ro-corrupt");
        let path = log_path(&dir);
        let (_, starts) = write_log(&path, 3);
        let clean = fs::read(&path).unwrap();
        let mut long_tail = clean.clone();
        long_tail.resize(clean.len() + MAX_TAIL as usize + 1, 0);
        let mut bad_middle = clean.clone();
        bad_middle[starts[1] + 10] ^= 0x10;
        for (bytes, index) in [(long_tail, 3), (bad_middle, 1)] {
            fs::write(&path, &bytes).unwrap();
            assert_eq!(corrupt_read_only_at(&path), index);
            assert_eq!(corrupt_at(&path), index);
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert!(sidecars(&dir).is_empty());
        }
    }

    #[test]
    fn read_only_open_of_a_missing_log_creates_nothing() {
        let dir = TestDir::new("oplog-ro-missing");
        let path = log_path(&dir);
        assert!(matches!(
            OpLogFile::open_read_only(&path),
            Err(KernelError::Io(_))
        ));
        assert!(!path.exists());
    }

    #[test]
    fn read_only_open_works_on_a_read_only_file_and_refuses_appends() {
        let dir = TestDir::new("oplog-ro-file");
        let path = log_path(&dir);
        let (records, _) = write_log(&path, 2);
        let before = fs::read(&path).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms.clone()).unwrap();
        let (mut log, _) = OpLogFile::open_read_only(&path).unwrap();
        assert_eq!(log.records(), records);
        assert!(matches!(
            log.append(&record(9)),
            Err(KernelError::InvalidParams(_))
        ));
        assert_eq!(log.records(), records);
        drop(log);
        assert_eq!(fs::read(&path).unwrap(), before);
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(&path, perms).unwrap();
    }

    #[test]
    fn append_batch_round_trips_and_validates_all_records_before_writing() {
        let dir = TestDir::new("oplog-batch-roundtrip");
        let path = log_path(&dir);
        let (mut log, _) = OpLogFile::open(&path).unwrap();
        let batch = vec![record(1), record(2)];
        log.append_batch(&batch).unwrap();
        assert_eq!(log.records(), batch);
        let after_first = fs::read(&path).unwrap();

        // A batch whose second record is invalid leaves file and memory untouched.
        let mut bad = record(4);
        bad.signature = Signature::new(SigAlgorithm::InterimMlDsa87EcdsaP384, vec![1]);
        assert!(matches!(
            log.append_batch(&[record(3), bad]),
            Err(KernelError::InvalidParams(_))
        ));
        assert_eq!(log.records(), batch);
        assert_eq!(fs::read(&path).unwrap(), after_first);
        drop(log);

        // Reopen reads both frames in order.
        let (reopened, report) = OpLogFile::open(&path).unwrap();
        assert_eq!(report.discarded_tail_bytes, 0);
        assert_eq!(reopened.records(), batch);

        // Read-only log refuses append_batch.
        let (mut ro, _) = OpLogFile::open_read_only(&path).unwrap();
        assert!(matches!(
            ro.append_batch(&[record(5)]),
            Err(KernelError::InvalidParams(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), after_first);
    }

    #[test]
    fn append_batch_torn_tail_recovery_handles_partial_multi_frame_writes() {
        let dir = TestDir::new("oplog-batch-torn");
        let path = log_path(&dir);
        let (mut log, _) = OpLogFile::open(&path).unwrap();
        let r0 = record(0);
        let r1 = record(1);
        let r2 = record(2);
        log.append(&r0).unwrap();
        let start_r1 = log.end as usize;
        log.append_batch(&[r1.clone(), r2.clone()]).unwrap();
        let full = fs::read(&path).unwrap();
        let r1_frame_len = 4 + r1.encode().unwrap().len() + 4;
        let start_r2 = start_r1 + r1_frame_len;
        drop(log);

        // 1. Partial write truncated inside frame 1 (r1): recovers r0 only.
        let cut_in_r1 = start_r1 + 25;
        fs::write(&path, &full[..cut_in_r1]).unwrap();
        let (recovered, report) = OpLogFile::open(&path).unwrap();
        assert_eq!(recovered.records(), std::slice::from_ref(&r0));
        assert_eq!(report.discarded_tail_bytes, 25);
        assert_eq!(report.discarded_tail_offset, start_r1 as u64);
        let sidecar = report.sidecar.unwrap();
        assert_eq!(fs::read(&sidecar).unwrap(), &full[start_r1..cut_in_r1]);
        fs::remove_file(sidecar).unwrap();
        drop(recovered);

        // 2. Complete frame 1 (r1) + partial frame 2 (r2): keeps [r0, r1], discards torn r2.
        let cut_in_r2 = start_r2 + 37;
        fs::write(&path, &full[..cut_in_r2]).unwrap();
        let (recovered, report) = OpLogFile::open(&path).unwrap();
        assert_eq!(recovered.records(), &[r0, r1]);
        assert_eq!(report.discarded_tail_bytes, 37);
        assert_eq!(report.discarded_tail_offset, start_r2 as u64);
        let sidecar = report.sidecar.unwrap();
        assert_eq!(fs::read(&sidecar).unwrap(), &full[start_r2..cut_in_r2]);
        fs::remove_file(sidecar).unwrap();
    }

    #[test]
    fn append_batch_rolls_back_on_write_and_sync_failure() {
        use std::io::{self, Seek, SeekFrom, Write};

        struct FaultIo {
            file: File,
            fail_write_after: Option<usize>,
            fail_sync_once: bool,
            fail_truncate: bool,
        }

        impl frames::AppendIo for FaultIo {
            fn seek_to(&mut self, offset: u64) -> io::Result<()> {
                self.file.seek(SeekFrom::Start(offset)).map(|_| ())
            }

            fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
                if let Some(keep) = self.fail_write_after.take() {
                    self.file.write_all(&frame[..keep])?;
                    return Err(io::Error::other("injected write failure"));
                }
                self.file.write_all(frame)
            }

            fn sync_data(&mut self) -> io::Result<()> {
                if self.fail_sync_once {
                    self.fail_sync_once = false;
                    return Err(io::Error::other("injected sync failure"));
                }
                self.file.sync_data()
            }

            fn truncate(&mut self, len: u64) -> io::Result<()> {
                if self.fail_truncate {
                    return Err(io::Error::other("injected truncate failure"));
                }
                self.file.set_len(len)
            }
        }

        let dir = TestDir::new("oplog-batch-fault");
        let path = log_path(&dir);
        let (mut log, _) = OpLogFile::open(&path).unwrap();
        log.append(&record(0)).unwrap();
        let baseline_end = log.end;
        let baseline_bytes = fs::read(&path).unwrap();

        // 1. Write failure after partial bytes rolls back to baseline_end.
        let file = log.file.take().unwrap();
        let mut fault = FaultIo {
            file,
            fail_write_after: Some(64),
            fail_sync_once: false,
            fail_truncate: false,
        };
        let err = log
            .append_batch_with_io(&mut fault, &[record(1), record(2)])
            .unwrap_err();
        assert!(matches!(err, KernelError::Io(_)));
        assert_eq!(log.end, baseline_end);
        assert_eq!(log.records(), &[record(0)]);
        assert_eq!(fs::read(&path).unwrap(), baseline_bytes);

        // 2. Sync failure after full write rolls back to baseline_end.
        fault.fail_sync_once = true;
        let err = log
            .append_batch_with_io(&mut fault, &[record(1), record(2)])
            .unwrap_err();
        assert!(matches!(err, KernelError::Io(_)));
        assert_eq!(log.end, baseline_end);
        assert_eq!(log.records(), &[record(0)]);
        assert_eq!(fs::read(&path).unwrap(), baseline_bytes);

        // 3. Subsequent clean batch succeeds after durable rollback.
        log.append_batch_with_io(&mut fault, &[record(1), record(2)])
            .unwrap();
        assert_eq!(log.records(), &[record(0), record(1), record(2)]);

        // 4. Rollback failure poisons append_state.
        let pre_poison_records = log.records().to_vec();
        fault.fail_sync_once = true;
        fault.fail_truncate = true;
        let err = log
            .append_batch_with_io(&mut fault, &[record(3), record(4)])
            .unwrap_err();
        assert!(matches!(err, KernelError::AppendRollbackUncertain { .. }));
        assert_eq!(log.records(), pre_poison_records);
        let err = log
            .append_batch_with_io(&mut fault, &[record(5)])
            .unwrap_err();
        assert!(matches!(err, KernelError::AppendStateUncertain));
        log.file = Some(fault.file);
    }

    #[test]
    fn stored_record_prefix_matches_canonical_domain_tag() {
        let mut expected = crate::encoding::DomainTag::STORED_RECORD
            .name()
            .as_bytes()
            .to_vec();
        expected.push(0);
        assert_eq!(STORED_RECORD_PREFIX, expected.as_slice());
        assert!(record(0)
            .encode()
            .unwrap()
            .starts_with(STORED_RECORD_PREFIX));
    }

    #[test]
    fn read_only_open_handles_64kib_adversarial_repeating_tails_and_detects_hidden_record() {
        let dir = TestDir::new("oplog-adversarial-tail");
        let path = log_path(&dir);
        let (records, _) = write_log(&path, 1);
        let clean = fs::read(&path).unwrap();
        let max_tail = usize::try_from(MAX_TAIL).unwrap();

        // 1. 64 KiB repeating tail without STORED_RECORD tag is accepted as unrecovered tail.
        let mut rep_tail = Vec::with_capacity(max_tail);
        rep_tail.extend_from_slice(&u32::MAX.to_be_bytes());
        let pattern = [0x00u8, 0x00, 0x7f, 0xff, 0xaa, 0xbb];
        while rep_tail.len() < max_tail {
            let take = (max_tail - rep_tail.len()).min(pattern.len());
            rep_tail.extend_from_slice(&pattern[..take]);
        }
        let mut bytes = clean.clone();
        bytes.extend_from_slice(&rep_tail);
        fs::write(&path, &bytes).unwrap();
        let (log, report) = OpLogFile::open_read_only(&path).unwrap();
        assert_eq!(log.records(), records);
        assert_eq!(report.unrecovered_tail_bytes, MAX_TAIL);

        // 2. 64 KiB tag-repeating tail exercises lazy prefix-CRC fallback and is still accepted.
        let mut tag_chunk = Vec::with_capacity(4 + STORED_RECORD_PREFIX.len());
        tag_chunk.extend_from_slice(&16384u32.to_be_bytes());
        tag_chunk.extend_from_slice(STORED_RECORD_PREFIX);
        let mut tag_tail = Vec::with_capacity(max_tail);
        tag_tail.extend_from_slice(&u32::MAX.to_be_bytes());
        while tag_tail.len() < max_tail {
            let take = (max_tail - tag_tail.len()).min(tag_chunk.len());
            tag_tail.extend_from_slice(&tag_chunk[..take]);
        }
        let mut bytes = clean.clone();
        bytes.extend_from_slice(&tag_tail);
        fs::write(&path, &bytes).unwrap();
        let (log, report) = OpLogFile::open_read_only(&path).unwrap();
        assert_eq!(log.records(), records);
        assert_eq!(report.unrecovered_tail_bytes, MAX_TAIL);

        // 3. Embedding a real StoredRecord frame near the end of the tag-repeating tail is Corrupt.
        let hidden_body = record(2).encode().unwrap();
        let mut hidden_frame = Vec::with_capacity(hidden_body.len() + 8);
        hidden_frame.extend_from_slice(&(hidden_body.len() as u32).to_be_bytes());
        hidden_frame.extend_from_slice(&hidden_body);
        hidden_frame.extend_from_slice(&crc32c::crc32c(&hidden_body).to_be_bytes());
        let insert_at = tag_tail.len() - hidden_frame.len() - 7;
        tag_tail[insert_at..insert_at + hidden_frame.len()].copy_from_slice(&hidden_frame);
        let mut bytes = clean;
        bytes.extend_from_slice(&tag_tail);
        fs::write(&path, &bytes).unwrap();
        assert_eq!(corrupt_read_only_at(&path), 1);
        assert_eq!(corrupt_at(&path), 1);
    }
}
