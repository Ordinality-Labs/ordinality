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
}
