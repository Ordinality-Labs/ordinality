//! Boundary-only read-only resume and open-file fallback helpers for
//! [`super::OpLogFile`].

use std::fs::{File, Metadata};
use std::io;
use std::path::{Path, PathBuf};

use super::frames::{self, AppendState, Frame, ReadReport};
use super::oplog::{verify_boundary_frame, OpLogFile, STRICT_TAIL_RULE};
use crate::error::KernelError;
use crate::record::{LocalOperationRecord, StoredRecord};

impl OpLogFile {
    /// Constructs a read-only [`OpLogFile`] from an already-opened file handle
    /// and verified frame table.
    #[doc(hidden)]
    pub fn from_read_only_parts(path: PathBuf, file: File, frames: Vec<Frame>, end: u64) -> Self {
        Self {
            path,
            file: Some(file),
            writable: false,
            frames,
            end,
            append_state: AppendState::default(),
        }
    }

    /// Constructs a writable [`OpLogFile`] from an already-opened read-write
    /// file handle and verified frame table.
    #[doc(hidden)]
    pub fn from_writable_parts(path: PathBuf, file: File, frames: Vec<Frame>, end: u64) -> Self {
        Self {
            path,
            file: Some(file),
            writable: true,
            frames,
            end,
            append_state: AppendState::default(),
        }
    }

    /// Opens `.ord/oplog` read-only, runs `verify_file` on the opened handle,
    /// verifies only the single boundary frame at `last_frame.offset` ending at
    /// `start_offset`, and streams any frames appended after `start_offset` to
    /// `visit`.
    ///
    /// Returns `Ok(None)` if the file is shorter than `start_offset` or the
    /// boundary frame does not match, signaling the caller to fall back to a
    /// full byte-0 scan. Never creates, writes, copies, or truncates the file.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn open_read_only_from_boundary_and_stream_verified<E>(
        path: impl AsRef<Path>,
        start_offset: u64,
        prefix_len: usize,
        last_frame: Frame,
        verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
        expected_last_payload: impl FnOnce(&[u8]) -> bool,
        mut visit: impl FnMut(usize, &[u8], LocalOperationRecord) -> Result<(), E>,
    ) -> Result<Option<(File, Vec<Frame>, ReadReport, Option<E>)>, KernelError> {
        let mut position: usize = prefix_len;
        let mut first_err: Option<E> = None;
        let Some(read) = frames::read_from_boundary(
            path.as_ref(),
            STRICT_TAIL_RULE,
            start_offset,
            prefix_len,
            verify_file,
            |file, _file_len| {
                if start_offset == 0 {
                    return Ok(prefix_len == 0);
                }
                if prefix_len == 0 {
                    return Ok(false);
                }
                verify_boundary_frame(file, start_offset, &[last_frame], expected_last_payload)
            },
            |body| {
                let (payload, decoded) =
                    StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(body)
                        .ok()?;
                if first_err.is_none()
                    && let Err(err) = visit(position, payload, decoded.record)
                {
                    first_err = Some(err);
                }
                position = position.saturating_add(1);
                Some(())
            },
        )?
        else {
            return Ok(None);
        };
        Ok(Some((read.file, read.frames, read.report, first_err)))
    }

    /// Replays an already-opened read-only `.ord/oplog` handle from byte 0
    /// without reopening `path`, streaming each accepted frame to `visit`.
    #[doc(hidden)]
    pub fn read_only_from_file_and_stream<E>(
        path: PathBuf,
        file: File,
        mut visit: impl FnMut(usize, &[u8], LocalOperationRecord) -> Result<(), E>,
    ) -> Result<(Self, ReadReport, Option<E>), KernelError> {
        let mut position: usize = 0;
        let mut first_err: Option<E> = None;
        let read = frames::read_from_open_file(file, STRICT_TAIL_RULE, |body| {
            let (payload, decoded) =
                StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(body).ok()?;
            if first_err.is_none()
                && let Err(err) = visit(position, payload, decoded.record)
            {
                first_err = Some(err);
            }
            position = position.saturating_add(1);
            Some(())
        })?;
        let end = read.report.unrecovered_tail_offset;
        Ok((
            Self::from_read_only_parts(path, read.file, read.frames, end),
            read.report,
            first_err,
        ))
    }
}
