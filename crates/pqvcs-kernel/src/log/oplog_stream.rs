//! Streaming Operation_Log handle ([`OpLogStream`]) that replays from a
//! validated [`OpLogAnchor`] offset without retaining `Vec<StoredRecord>`
//! signature bytes in memory.

use std::fs::File;
use std::path::Path;

use super::frames::{AppendIo, AppendState, OpenReport, ReadReport};
use super::frames_stream::{
    append_batch_stream, finish_open_stream, finish_read_stream, read_single_frame, StreamError,
};
use super::oplog::{
    decode_operation, decode_operation_parts, MAX_OP_RECORD, MAX_TAIL, STRICT_TAIL_RULE,
};
use crate::encoding::Canonical;
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::record::{LocalOperationRecord, StoredRecord};
use crate::regular_file;

/// Validation anchor describing a previously indexed prefix of `.ord/oplog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpLogAnchor {
    /// Byte offset immediately after the last indexed frame (0 when empty).
    pub indexed_offset: u64,
    /// Number of indexed frames in the prefix.
    pub frame_count: u64,
    /// Start byte offset of the last indexed frame (`None` when `frame_count == 0`).
    pub last_frame_offset: Option<u64>,
    /// `Op_ID` of the last indexed frame (`None` when `frame_count == 0`).
    pub last_op_id: Option<ObjectId>,
}

/// One decoded Operation_Log frame yielded during a streaming scan, with
/// signature bytes already dropped.
#[derive(Debug)]
pub struct StreamedOp {
    /// Zero-based frame index in `.ord/oplog`.
    pub index: u64,
    /// Byte offset where this frame starts in `.ord/oplog`.
    pub frame_offset: u64,
    /// Byte offset immediately after this frame in `.ord/oplog`.
    pub next_offset: u64,
    /// Canonical `Op_ID` of this operation under the caller's hash algorithm.
    pub op_id: ObjectId,
    /// The decoded `LocalOperationRecord`.
    pub record: LocalOperationRecord,
}

/// A lightweight Operation_Log handle that appends durably without retaining
/// `Vec<StoredRecord>` or `Vec<Frame>` in memory.
#[derive(Debug)]
pub struct OpLogStream {
    /// `None` when opened read-only.
    file: Option<File>,
    /// Byte offset where the next frame will be appended.
    end: u64,
    /// Total number of acknowledged frames in the log.
    frame_count: u64,
    /// Start byte offset of the last acknowledged frame, if any.
    last_frame_offset: Option<u64>,
    append_state: AppendState,
}

/// Checks whether `anchor` matches the frame ending at `anchor.indexed_offset`
/// in `file`.
fn anchor_matches(
    file: &File,
    file_len: u64,
    hash_alg: HashAlgorithm,
    anchor: &OpLogAnchor,
) -> Result<bool, KernelError> {
    if anchor.frame_count == 0 {
        return Ok(anchor.indexed_offset == 0
            && anchor.last_frame_offset.is_none()
            && anchor.last_op_id.is_none());
    }
    let (Some(last_offset), Some(expected_id)) = (anchor.last_frame_offset, &anchor.last_op_id)
    else {
        return Ok(false);
    };
    let Some(body) =
        read_single_frame(file, file_len, last_offset, anchor.indexed_offset, MAX_TAIL)?
    else {
        return Ok(false);
    };
    let Some((stored, _record)) = decode_operation_parts(&body) else {
        return Ok(false);
    };
    let actual_id = ObjectId::of_encoded(hash_alg, &stored.payload);
    Ok(actual_id == *expected_id)
}

impl OpLogStream {
    /// Opens `.ord/oplog` for reading and writing, validates an optional
    /// [`OpLogAnchor`], streams only frames after the anchor (or from byte 0
    /// on mismatch/absence), and recovers any accepted tail into a sidecar.
    ///
    /// Returns `(stream, report, anchor_matched)`. When `anchor_matched` is
    /// `false`, frames were streamed from index 0.
    pub fn open_streaming<E>(
        path: impl AsRef<Path>,
        hash_alg: HashAlgorithm,
        anchor: Option<&OpLogAnchor>,
        mut on_op: impl FnMut(StreamedOp) -> Result<(), E>,
    ) -> Result<(Self, OpenReport, bool), StreamError<E>> {
        let path = path.as_ref();
        let file = regular_file::open(path, true).map_err(KernelError::from)?;
        let file_len = file.metadata().map_err(KernelError::from)?.len();
        let (anchor_ok, start_offset, start_index, prior_last_offset) = match anchor {
            Some(a) if anchor_matches(&file, file_len, hash_alg, a)? => {
                (true, a.indexed_offset, a.frame_count, a.last_frame_offset)
            }
            _ => (false, 0, 0, None),
        };

        let opened = finish_open_stream(
            file,
            path,
            file_len,
            start_offset,
            start_index,
            STRICT_TAIL_RULE,
            &mut |index, frame_offset, next_offset, body| {
                let Some((stored, record)) = decode_operation_parts(body) else {
                    return Ok(false);
                };
                let op_id = ObjectId::of_encoded(hash_alg, &stored.payload);
                drop(stored);
                on_op(StreamedOp {
                    index,
                    frame_offset,
                    next_offset,
                    op_id,
                    record,
                })?;
                Ok(true)
            },
        )?;

        Ok((
            Self {
                file: Some(opened.file),
                end: opened.end,
                frame_count: opened.frame_count,
                last_frame_offset: opened.last_frame_offset.or(prior_last_offset),
                append_state: AppendState::default(),
            },
            opened.report,
            anchor_ok,
        ))
    }

    /// Opens `.ord/oplog` read-only without modifying it, validates an optional
    /// [`OpLogAnchor`], and streams only frames after the anchor (or from byte 0
    /// on mismatch/absence).
    ///
    /// Returns `(stream, report, anchor_matched)`. When `anchor_matched` is
    /// `false`, frames were streamed from index 0.
    pub fn open_read_only_streaming<E>(
        path: impl AsRef<Path>,
        hash_alg: HashAlgorithm,
        anchor: Option<&OpLogAnchor>,
        mut on_op: impl FnMut(StreamedOp) -> Result<(), E>,
    ) -> Result<(Self, ReadReport, bool), StreamError<E>> {
        let path = path.as_ref();
        let file = regular_file::open(path, false).map_err(KernelError::from)?;
        let file_len = file.metadata().map_err(KernelError::from)?.len();
        let (anchor_ok, start_offset, start_index, prior_last_offset) = match anchor {
            Some(a) if anchor_matches(&file, file_len, hash_alg, a)? => {
                (true, a.indexed_offset, a.frame_count, a.last_frame_offset)
            }
            _ => (false, 0, 0, None),
        };

        let read = finish_read_stream(
            &file,
            file_len,
            start_offset,
            start_index,
            STRICT_TAIL_RULE,
            &mut |index, frame_offset, next_offset, body| {
                let Some((stored, record)) = decode_operation_parts(body) else {
                    return Ok(false);
                };
                let op_id = ObjectId::of_encoded(hash_alg, &stored.payload);
                drop(stored);
                on_op(StreamedOp {
                    index,
                    frame_offset,
                    next_offset,
                    op_id,
                    record,
                })?;
                Ok(true)
            },
        )?;

        Ok((
            Self {
                file: None,
                end: read.end,
                frame_count: read.frame_count,
                last_frame_offset: read.last_frame_offset.or(prior_last_offset),
                append_state: AppendState::default(),
            },
            read.report,
            anchor_ok,
        ))
    }

    /// Appends every record in `records` as contiguous frames with a single
    /// write and a single `sync_data` flush, identical to
    /// [`super::OpLogFile::append_batch`] but without retaining `StoredRecord`s.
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
        io: &mut impl AppendIo,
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
        let added = u64::try_from(records.len())
            .map_err(|_| KernelError::InvalidParams("too many records in batch"))?;
        let last_offset = append_batch_stream(io, &mut self.end, &mut self.append_state, &bodies)?;
        if let Some(offset) = last_offset {
            self.last_frame_offset = Some(offset);
            self.frame_count = self.frame_count.saturating_add(added);
        }
        Ok(())
    }

    /// Byte offset immediately after the last acknowledged frame.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Number of acknowledged frames in the log.
    pub fn frame_count(&self) -> u64 {
        self.frame_count
    }

    /// Builds the current [`OpLogAnchor`] given the `Op_ID` of the last frame.
    pub fn anchor(&self, last_op_id: Option<ObjectId>) -> OpLogAnchor {
        OpLogAnchor {
            indexed_offset: self.end,
            frame_count: self.frame_count,
            last_frame_offset: self.last_frame_offset,
            last_op_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::crypto::{KeyId, Profile, SigAlgorithm, Signature, MLDSA87_SIGNATURE_LEN};
    use crate::record::{op_type, Payload, SignedHeader};
    use crate::store::test_dir::TestDir;

    fn make_record(i: u8) -> (StoredRecord, ObjectId) {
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
                client_time: u64::from(i) * 1000,
            },
        };
        let encoded_payload = payload.encode().unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded_payload);
        let stored = StoredRecord {
            payload: encoded_payload,
            signature: Signature::new(SigAlgorithm::MlDsa87, vec![i; MLDSA87_SIGNATURE_LEN]),
        };
        (stored, id)
    }

    #[test]
    fn streaming_from_anchor_replays_only_tail_frames() {
        let dir = TestDir::new("oplog-stream-anchor");
        let path = dir.path().join("oplog");
        let (mut stream, report, matched) =
            OpLogStream::open_streaming(&path, HashAlgorithm::Sha384, None, |_| Ok::<(), ()>(()))
                .unwrap();
        assert_eq!(report.discarded_tail_bytes, 0);
        assert!(!matched);

        let (r0, id0) = make_record(0);
        let (r1, id1) = make_record(1);
        let (r2, id2) = make_record(2);
        let (r3, id3) = make_record(3);

        stream.append_batch(&[r0, r1]).unwrap();
        let anchor_at_2 = stream.anchor(Some(id1.clone()));
        assert_eq!(anchor_at_2.frame_count, 2);

        stream.append_batch(&[r2, r3]).unwrap();
        drop(stream);

        let mut seen = Vec::new();
        let (ro, ro_report, matched) = OpLogStream::open_read_only_streaming(
            &path,
            HashAlgorithm::Sha384,
            Some(&anchor_at_2),
            |op| {
                seen.push((op.index, op.op_id, op.record.client_time));
                Ok::<(), ()>(())
            },
        )
        .unwrap();
        assert!(matched);
        assert_eq!(ro_report.unrecovered_tail_bytes, 0);
        assert_eq!(ro.frame_count(), 4);
        assert_eq!(seen, vec![(2, id2, 2000), (3, id3, 3000)]);

        // Mismatched Op_ID in anchor falls back to offset 0 and streams all 4 frames.
        let mut bad_anchor = anchor_at_2;
        bad_anchor.last_op_id = Some(id0);
        let mut full_seen = Vec::new();
        let (_, _, matched) = OpLogStream::open_read_only_streaming(
            &path,
            HashAlgorithm::Sha384,
            Some(&bad_anchor),
            |op| {
                full_seen.push(op.index);
                Ok::<(), ()>(())
            },
        )
        .unwrap();
        assert!(!matched);
        assert_eq!(full_seen, vec![0, 1, 2, 3]);
    }

    #[test]
    fn streaming_handles_torn_tail_and_corruption_after_valid_anchor() {
        let dir = TestDir::new("oplog-stream-tail");
        let path = dir.path().join("oplog");
        let (mut stream, _, _) =
            OpLogStream::open_streaming(&path, HashAlgorithm::Sha384, None, |_| Ok::<(), ()>(()))
                .unwrap();
        let (r0, _) = make_record(0);
        let (r1, id1) = make_record(1);
        stream.append_batch(&[r0, r1]).unwrap();
        let anchor = stream.anchor(Some(id1));
        let clean_bytes = fs::read(&path).unwrap();
        drop(stream);

        // Append a torn tail after the valid anchor.
        let mut torn = clean_bytes.clone();
        torn.extend_from_slice(&[0xaa; 37]);
        fs::write(&path, &torn).unwrap();

        let (_, ro_report, matched) = OpLogStream::open_read_only_streaming(
            &path,
            HashAlgorithm::Sha384,
            Some(&anchor),
            |_| Ok::<(), ()>(()),
        )
        .unwrap();
        assert!(matched);
        assert_eq!(ro_report.unrecovered_tail_bytes, 37);
        assert_eq!(ro_report.unrecovered_tail_offset, anchor.indexed_offset);
        assert_eq!(fs::read(&path).unwrap(), torn);

        // Write open recovers the torn tail into a sidecar and truncates cleanly.
        let (recovered, open_report, matched) =
            OpLogStream::open_streaming(&path, HashAlgorithm::Sha384, Some(&anchor), |_| {
                Ok::<(), ()>(())
            })
            .unwrap();
        assert!(matched);
        assert_eq!(open_report.discarded_tail_bytes, 37);
        assert!(open_report.sidecar.is_some());
        assert_eq!(recovered.frame_count(), 2);
        assert_eq!(fs::read(&path).unwrap(), clean_bytes);
        drop(recovered);

        // A tail exceeding MAX_TAIL after the anchor reports Corrupt at index 2.
        let mut bad_tail = clean_bytes;
        bad_tail.resize(bad_tail.len() + (MAX_TAIL as usize) + 1, 0);
        fs::write(&path, &bad_tail).unwrap();
        let err = OpLogStream::open_read_only_streaming(
            &path,
            HashAlgorithm::Sha384,
            Some(&anchor),
            |_| Ok::<(), ()>(()),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            StreamError::Kernel(KernelError::Corrupt { index: 2 })
        ));
    }
}
