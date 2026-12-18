//! M2's Operation_Log file, `.sor/oplog` (M2 Requirement 4).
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
use crate::hash::{HashAlgorithm, ObjectId};
use crate::record::{LocalOperationRecord, StoredRecord};

/// The longest Stored_Record an Operation_Log frame holds: 64 KiB. A
/// composite Operation is about 6 KB.
pub const MAX_OP_RECORD: usize = 64 * 1024;

/// The longest tail the strict rule accepts: one maximum frame.
const MAX_TAIL: u64 = (MAX_OP_RECORD as u64) + FRAME_OVERHEAD;

/// Anchor describing the indexed prefix of an Operation_Log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpLogAnchor {
    /// Byte offset immediately after the last indexed frame.
    pub end_offset: u64,
    /// Number of indexed frames before `end_offset`.
    pub frame_count: u64,
    /// Byte offset where the last indexed frame starts (0 when `frame_count == 0`).
    pub tail_frame_offset: u64,
    /// Digest of the last indexed frame's `StoredRecord.payload` (empty when `frame_count == 0`).
    pub tail_payload_digest: Vec<u8>,
}

/// How the last acknowledged frame's payload digest is remembered.
#[derive(Debug, Clone)]
enum TailDigest {
    None,
    Payload(Vec<u8>),
    Digest { alg: HashAlgorithm, digest: Vec<u8> },
}

/// An open Operation_Log, with records read into memory.
#[derive(Debug)]
pub struct OpLogFile {
    /// `None` when opened read-only.
    file: Option<File>,
    frames: Vec<Frame>,
    /// Where the next frame goes: the end of the last acknowledged frame.
    end: u64,
    /// Number of frames before `records[0]` (0 for full opens).
    base_frame_count: u64,
    /// Start byte offset of the last acknowledged frame (0 when empty).
    last_frame_offset: u64,
    /// Payload or digest of the last acknowledged frame.
    tail_digest: TailDigest,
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

fn tail_check_predicate(
    anchor: &OpLogAnchor,
    hash: HashAlgorithm,
) -> impl FnOnce(&[u8]) -> bool + '_ {
    move |body: &[u8]| {
        let Some(stored) = StoredRecord::decode(body).ok() else {
            return false;
        };
        let digest = ObjectId::of_encoded(hash, &stored.payload);
        digest.digest() == anchor.tail_payload_digest.as_slice()
    }
}

fn full_tail_state(frames: &[Frame], records: &[StoredRecord]) -> (u64, TailDigest) {
    match (frames.last(), records.last()) {
        (Some(frame), Some(record)) => (frame.offset, TailDigest::Payload(record.payload.clone())),
        _ => (0, TailDigest::None),
    }
}

fn anchor_tail_state(
    anchor: &OpLogAnchor,
    hash: HashAlgorithm,
    frames: &[Frame],
    records: &[StoredRecord],
) -> (u64, TailDigest) {
    match (frames.last(), records.last()) {
        (Some(frame), Some(record)) => (frame.offset, TailDigest::Payload(record.payload.clone())),
        _ if anchor.frame_count == 0 => (0, TailDigest::None),
        _ => (
            anchor.tail_frame_offset,
            TailDigest::Digest {
                alg: hash,
                digest: anchor.tail_payload_digest.clone(),
            },
        ),
    }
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
        let opened = frames::open(
            path.as_ref(),
            TailRule::Strict { max_tail: MAX_TAIL },
            decode_operation,
        )?;
        let (last_frame_offset, tail_digest) = full_tail_state(&opened.frames, &opened.bodies);
        Ok((
            Self {
                file: Some(opened.file),
                frames: opened.frames,
                end: opened.end,
                base_frame_count: 0,
                last_frame_offset,
                tail_digest,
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
        let opened = frames::open(
            path.as_ref(),
            TailRule::Strict { max_tail: MAX_TAIL },
            decode_operation_parts,
        )?;
        let frames::Opened {
            file,
            frames,
            end,
            bodies,
            report,
        } = opened;
        let (records, operations) = split_operation_parts(bodies);
        let (last_frame_offset, tail_digest) = full_tail_state(&frames, &records);
        Ok((
            Self {
                file: Some(file),
                frames,
                end,
                base_frame_count: 0,
                last_frame_offset,
                tail_digest,
                append_state: AppendState::default(),
                records,
            },
            report,
            operations,
        ))
    }

    /// Opens the Operation_Log at `path` for writing starting from `anchor`,
    /// validating the cached byte offset and tail frame digest and scanning
    /// only frames appended after `anchor.end_offset`.
    ///
    /// Returns `Ok(None)` if the file does not match `anchor` (for example,
    /// truncated or modified tail frame), so the caller can fall back to
    /// [`open_with_operations`](Self::open_with_operations). Recovery and
    /// corruption rules for frames after `anchor.end_offset` match [`open`]'s.
    pub fn open_from_anchor(
        path: impl AsRef<Path>,
        anchor: &OpLogAnchor,
        hash: HashAlgorithm,
    ) -> Result<Option<(Self, OpenReport, Vec<LocalOperationRecord>)>, KernelError> {
        if anchor.frame_count > 0 && anchor.tail_payload_digest.len() != hash.len() {
            return Ok(None);
        }
        if anchor.frame_count == 0
            && (anchor.end_offset != 0
                || anchor.tail_frame_offset != 0
                || !anchor.tail_payload_digest.is_empty())
        {
            return Ok(None);
        }
        let Some(opened) = frames::open_from_offset(
            path.as_ref(),
            anchor.end_offset,
            anchor.frame_count,
            anchor.tail_frame_offset,
            TailRule::Strict { max_tail: MAX_TAIL },
            tail_check_predicate(anchor, hash),
            decode_operation_parts,
        )?
        else {
            return Ok(None);
        };
        let frames::Opened {
            file,
            frames,
            end,
            bodies,
            report,
        } = opened;
        let (records, operations) = split_operation_parts(bodies);
        let (last_frame_offset, tail_digest) = anchor_tail_state(anchor, hash, &frames, &records);
        Ok(Some((
            Self {
                file: Some(file),
                frames,
                end,
                base_frame_count: anchor.frame_count,
                last_frame_offset,
                tail_digest,
                append_state: AppendState::default(),
                records,
            },
            report,
            operations,
        )))
    }

    /// Reads the existing Operation_Log at `path` without changing it: the
    /// same records [`open`](Self::open) would return, with the same
    /// [`KernelError::Corrupt`] cases. An accepted tail is left in the file
    /// and reported. [`KernelError::Io`] if the file is missing or can't be
    /// read; it is never created. The result refuses [`append`](Self::append).
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<(Self, ReadReport), KernelError> {
        let read = frames::read(
            path.as_ref(),
            TailRule::Strict { max_tail: MAX_TAIL },
            decode_operation,
        )?;
        let (last_frame_offset, tail_digest) = full_tail_state(&read.frames, &read.bodies);
        Ok((
            Self {
                file: None,
                frames: Vec::new(),
                end: read.report.unrecovered_tail_offset,
                base_frame_count: 0,
                last_frame_offset,
                tail_digest,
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
        let read = frames::read(
            path.as_ref(),
            TailRule::Strict { max_tail: MAX_TAIL },
            decode_operation_parts,
        )?;
        let frames::ReadOnly {
            frames,
            bodies,
            report,
        } = read;
        let (records, operations) = split_operation_parts(bodies);
        let (last_frame_offset, tail_digest) = full_tail_state(&frames, &records);
        Ok((
            Self {
                file: None,
                frames: Vec::new(),
                end: report.unrecovered_tail_offset,
                base_frame_count: 0,
                last_frame_offset,
                tail_digest,
                append_state: AppendState::default(),
                records,
            },
            report,
            operations,
        ))
    }

    /// Reads the existing Operation_Log at `path` without modifying it,
    /// validating `anchor` and scanning only frames appended after
    /// `anchor.end_offset`. Returns `Ok(None)` on anchor mismatch so the
    /// caller can fall back to [`open_read_only_with_operations`](Self::open_read_only_with_operations).
    pub fn open_read_only_from_anchor(
        path: impl AsRef<Path>,
        anchor: &OpLogAnchor,
        hash: HashAlgorithm,
    ) -> Result<Option<(Self, ReadReport, Vec<LocalOperationRecord>)>, KernelError> {
        if anchor.frame_count > 0 && anchor.tail_payload_digest.len() != hash.len() {
            return Ok(None);
        }
        if anchor.frame_count == 0
            && (anchor.end_offset != 0
                || anchor.tail_frame_offset != 0
                || !anchor.tail_payload_digest.is_empty())
        {
            return Ok(None);
        }
        let Some(read) = frames::read_from_offset(
            path.as_ref(),
            anchor.end_offset,
            anchor.frame_count,
            anchor.tail_frame_offset,
            TailRule::Strict { max_tail: MAX_TAIL },
            tail_check_predicate(anchor, hash),
            decode_operation_parts,
        )?
        else {
            return Ok(None);
        };
        let frames::ReadOnly {
            frames,
            bodies,
            report,
        } = read;
        let (records, operations) = split_operation_parts(bodies);
        let (last_frame_offset, tail_digest) = anchor_tail_state(anchor, hash, &frames, &records);
        Ok(Some((
            Self {
                file: None,
                frames: Vec::new(),
                end: report.unrecovered_tail_offset,
                base_frame_count: anchor.frame_count,
                last_frame_offset,
                tail_digest,
                append_state: AppendState::default(),
                records,
            },
            report,
            operations,
        )))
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
                let read = frames::read_prefix(
                    path,
                    TailRule::Strict { max_tail: MAX_TAIL },
                    decode_operation,
                )?;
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
        let Some(file) = self.file.as_mut() else {
            return Err(KernelError::InvalidParams(
                "operation log is open read-only",
            ));
        };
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
        let start = self.end;
        frames::append(
            file,
            &mut self.frames,
            &mut self.end,
            &mut self.append_state,
            &body,
        )?;
        self.last_frame_offset = start;
        self.tail_digest = TailDigest::Payload(record.payload.clone());
        self.records.push(record.clone());
        Ok(())
    }

    /// Every record loaded into this handle, in the order appended. When
    /// opened from a non-zero anchor, this contains only frames after the
    /// anchor plus any subsequent appends.
    pub fn records(&self) -> &[StoredRecord] {
        &self.records
    }

    /// Whether [`records`](Self::records) holds the full log from frame 0.
    pub fn has_full_records(&self) -> bool {
        self.base_frame_count == 0
    }

    /// Byte offset immediately after the last acknowledged frame.
    pub fn end_offset(&self) -> u64 {
        self.end
    }

    /// Total number of acknowledged frames in the log.
    pub fn frame_count(&self) -> u64 {
        self.base_frame_count
            .saturating_add(u64::try_from(self.records.len()).unwrap_or(u64::MAX))
    }

    /// Anchor describing the current acknowledged end of this log.
    pub fn anchor(&self, hash: HashAlgorithm) -> OpLogAnchor {
        let frame_count = self.frame_count();
        if frame_count == 0 {
            return OpLogAnchor {
                end_offset: 0,
                frame_count: 0,
                tail_frame_offset: 0,
                tail_payload_digest: Vec::new(),
            };
        }
        let tail_payload_digest = match &self.tail_digest {
            TailDigest::None => Vec::new(),
            TailDigest::Payload(payload) => ObjectId::of_encoded(hash, payload).digest().to_vec(),
            TailDigest::Digest { alg, digest } if *alg == hash => digest.clone(),
            TailDigest::Digest { .. } => Vec::new(),
        };
        OpLogAnchor {
            end_offset: self.end,
            frame_count,
            tail_frame_offset: self.last_frame_offset,
            tail_payload_digest,
        }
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
    fn open_from_anchor_reads_only_appended_frames_and_recovers_tails() {
        let dir = TestDir::new("oplog-anchor");
        let path = log_path(&dir);
        let (records, starts) = write_log(&path, 5);
        let (mut log, _) = OpLogFile::open(&path).unwrap();
        let anchor = log.anchor(HashAlgorithm::Sha384);
        assert_eq!(anchor.frame_count, 5);
        assert_eq!(anchor.end_offset, fs::metadata(&path).unwrap().len());
        assert_eq!(anchor.tail_frame_offset, starts[4] as u64);

        // Warm hit with 0 new frames.
        let (ro_log, ro_report, ro_ops) =
            OpLogFile::open_read_only_from_anchor(&path, &anchor, HashAlgorithm::Sha384)
                .unwrap()
                .unwrap();
        assert!(ro_ops.is_empty());
        assert!(ro_log.records().is_empty());
        assert!(!ro_log.has_full_records());
        assert_eq!(ro_log.frame_count(), 5);
        assert_eq!(ro_log.anchor(HashAlgorithm::Sha384), anchor);
        assert_eq!(ro_report.unrecovered_tail_bytes, 0);

        // Append 2 more frames and catch up incrementally.
        let r5 = record(5);
        let r6 = record(6);
        log.append(&r5).unwrap();
        log.append(&r6).unwrap();
        let expected_anchor = log.anchor(HashAlgorithm::Sha384);
        drop(log);

        let (rw_log, rw_report, rw_ops) =
            OpLogFile::open_from_anchor(&path, &anchor, HashAlgorithm::Sha384)
                .unwrap()
                .unwrap();
        assert_eq!(rw_report.discarded_tail_bytes, 0);
        assert_eq!(rw_ops.len(), 2);
        assert_eq!(rw_log.records(), &[r5.clone(), r6.clone()]);
        assert_eq!(rw_log.frame_count(), 7);
        assert_eq!(rw_log.anchor(HashAlgorithm::Sha384), expected_anchor);

        // Torn tail after anchor is recovered to the exact good end offset.
        let clean = fs::read(&path).unwrap();
        let mut with_tail = clean.clone();
        with_tail.extend_from_slice(&[0xab; 32]);
        fs::write(&path, &with_tail).unwrap();
        let (rec_log, rec_report, rec_ops) =
            OpLogFile::open_from_anchor(&path, &anchor, HashAlgorithm::Sha384)
                .unwrap()
                .unwrap();
        assert_eq!(rec_ops.len(), 2);
        assert_eq!(rec_report.discarded_tail_bytes, 32);
        assert_eq!(rec_report.discarded_tail_offset, clean.len() as u64);
        assert_eq!(rec_log.end_offset(), clean.len() as u64);
        assert_eq!(fs::read(&path).unwrap(), clean);

        // Corrupt frame after anchor reports the global frame index (5).
        let mut bad_after = fs::read(&path).unwrap();
        let after_anchor = anchor.end_offset as usize;
        bad_after[after_anchor + 10] ^= 0x10;
        fs::write(&path, &bad_after).unwrap();
        assert!(matches!(
            OpLogFile::open_from_anchor(&path, &anchor, HashAlgorithm::Sha384),
            Err(KernelError::Corrupt { index: 5 })
        ));
        assert!(matches!(
            OpLogFile::open_read_only_from_anchor(&path, &anchor, HashAlgorithm::Sha384),
            Err(KernelError::Corrupt { index: 5 })
        ));
        fs::write(&path, &clean).unwrap();

        // Anchor mismatch (wrong digest, wrong offset, or truncated file) returns Ok(None).
        let mut wrong_digest = anchor.clone();
        wrong_digest.tail_payload_digest[0] ^= 0xff;
        assert!(
            OpLogFile::open_from_anchor(&path, &wrong_digest, HashAlgorithm::Sha384)
                .unwrap()
                .is_none()
        );
        let mut wrong_offset = anchor.clone();
        wrong_offset.end_offset += 1;
        assert!(
            OpLogFile::open_read_only_from_anchor(&path, &wrong_offset, HashAlgorithm::Sha384)
                .unwrap()
                .is_none()
        );
        let _ = records;
    }
}
