//! Atomic prefix compaction for [`OpLogFile`].
//!
//! Writes a new compacted operation log starting with a signed `CHECKPOINT`
//! operation followed by surviving operations into a unique temporary file in
//! the same directory, flushes it with `sync_all`, atomically replaces
//! `.ord/oplog`, and syncs the parent directory. The original `.ord/oplog`
//! remains untouched until the replacement is fully written and synced.

use std::path::Path;

use super::frames;
use super::oplog::{OpLogFile, MAX_OP_RECORD};
use crate::atomic_rename::{atomic_publish_file, AtomicPublishOptions, AtomicPublishSyncMode};
use crate::encoding::Canonical;
use crate::error::KernelError;
use crate::record::{LocalOperationRecord, StoredRecord};

/// Filename prefix for temporary staging files created during `.ord/oplog` compaction.
pub const OPLOG_COMPACT_TEMP_PREFIX: &str = "oplog.tmp-";

fn encode_and_validate_record(record: &StoredRecord) -> Result<Vec<u8>, KernelError> {
    let body = record.encode()?;
    if body.len() > MAX_OP_RECORD {
        return Err(KernelError::InvalidParams(
            "operation record is longer than 64 KiB",
        ));
    }
    StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(&body)
        .map_err(|_| KernelError::InvalidParams("not a stored local operation record"))?;
    Ok(body)
}

fn encode_frame_into(out: &mut Vec<u8>, body: &[u8]) -> Result<(), KernelError> {
    let len = u32::try_from(body.len())
        .map_err(|_| KernelError::InvalidParams("operation record exceeds u32 length"))?;
    let crc = crc32c::crc32c(body);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&crc.to_be_bytes());
    Ok(())
}

impl OpLogFile {
    /// Atomically replaces the operation log at `path` with `checkpoint` at
    /// position 0 followed by `surviving_records`.
    ///
    /// All records are encoded and validated in memory before any filesystem
    /// write occurs. The replacement file is staged under
    /// [`OPLOG_COMPACT_TEMP_PREFIX`], synced with `sync_all`, renamed over
    /// `path`, and followed by a parent directory sync. Returns the byte length
    /// of the newly published operation log.
    pub fn compact_with_checkpoint(
        path: impl AsRef<Path>,
        checkpoint: &StoredRecord,
        surviving_records: &[StoredRecord],
    ) -> Result<u64, KernelError> {
        let path = path.as_ref();
        let checkpoint_body = encode_and_validate_record(checkpoint)?;
        let mut bodies = Vec::with_capacity(surviving_records.len().saturating_add(1));
        bodies.push(checkpoint_body);
        let mut total_bytes: usize = 0;
        for record in surviving_records {
            let body = encode_and_validate_record(record)?;
            bodies.push(body);
        }
        for body in &bodies {
            let frame_len = usize::try_from(frames::FRAME_OVERHEAD)
                .unwrap_or(8)
                .saturating_add(body.len());
            total_bytes = total_bytes.saturating_add(frame_len);
        }

        let mut buf = Vec::with_capacity(total_bytes);
        for body in &bodies {
            encode_frame_into(&mut buf, body)?;
        }

        let options = AtomicPublishOptions::default()
            .with_temp_prefix(OPLOG_COMPACT_TEMP_PREFIX)
            .with_file_sync(AtomicPublishSyncMode::SyncAll)
            .with_sync_parent_dir(true);
        atomic_publish_file(path, &buf, options)
            .map_err(|err| KernelError::Io(err.into_io_error()))?;

        Ok(u64::try_from(buf.len()).unwrap_or(u64::MAX))
    }
}
