//! Offset-resumable frame scanning and refresh helpers for [`super::frames`].

use std::fs::{File, Metadata};
use std::io;
use std::path::Path;

use crate::error::KernelError;
use crate::regular_file;

use super::frames::{
    read_report, save_tail, scan_checked_from, Frame, OpenReport, Opened, ReadOnly, Scan, TailRule,
};

/// Opens the frame file at `path`, calls `verify_file` on the opened handle
/// and its metadata before reading any frames, and scans every frame from byte 0.
pub(crate) fn open_verified<T>(
    path: &Path,
    rule: TailRule,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Opened<T>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, true)?;
    verify_file(&file, &metadata)?;
    let file_len = metadata.len();
    let Scan {
        frames,
        end,
        bodies,
        corruption,
    } = scan_checked_from(&file, file_len, rule, 0, Vec::new(), &mut decode)?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let discarded_tail_bytes = file_len.saturating_sub(end);
    let sidecar = if discarded_tail_bytes > 0 {
        let sidecar = save_tail(&file, path, end, discarded_tail_bytes)?;
        file.set_len(end)?;
        file.sync_data()?;
        Some(sidecar)
    } else {
        None
    };
    Ok(Opened {
        file,
        frames,
        end,
        bodies,
        report: OpenReport {
            discarded_tail_bytes,
            discarded_tail_offset: end,
            sidecar,
        },
    })
}

/// Opens the existing frame file at `path` for reading only, calls
/// `verify_file` on the opened handle and its metadata before reading any
/// frames, and scans every frame from byte 0.
pub(crate) fn read_verified<T>(
    path: &Path,
    rule: TailRule,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<ReadOnly<T>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, false)?;
    verify_file(&file, &metadata)?;
    let file_len = metadata.len();
    let scan = scan_checked_from(&file, file_len, rule, 0, Vec::new(), &mut decode)?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    })
}

/// Opens the frame file at `path`, calls `verify_file` on the opened handle
/// and its metadata before reading any frames, and scans only frames at or
/// after `start_offset` once `file_len >= start_offset` and `verify_boundary`
/// returns `Ok(true)`. Returns `Ok(None)` if the file is shorter than
/// `start_offset` or `verify_boundary` rejects the prefix, signaling the
/// caller to fall back to a full byte-0 [`super::frames::open`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_from<T>(
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    verify_boundary: impl FnOnce(&File, u64) -> Result<bool, KernelError>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<Opened<T>>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, true)?;
    verify_file(&file, &metadata)?;
    let file_len = metadata.len();
    if file_len < start_offset || !verify_boundary(&file, file_len)? {
        return Ok(None);
    }
    let Scan {
        frames,
        end,
        bodies,
        corruption,
    } = scan_checked_from(
        &file,
        file_len,
        rule,
        start_offset,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let discarded_tail_bytes = file_len.saturating_sub(end);
    let sidecar = if discarded_tail_bytes > 0 {
        let sidecar = save_tail(&file, path, end, discarded_tail_bytes)?;
        file.set_len(end)?;
        file.sync_data()?;
        Some(sidecar)
    } else {
        None
    };
    Ok(Some(Opened {
        file,
        frames,
        end,
        bodies,
        report: OpenReport {
            discarded_tail_bytes,
            discarded_tail_offset: end,
            sidecar,
        },
    }))
}

/// Scans newly appended frames on an already-open writable `file` starting at
/// `start_offset`, applying `rule`'s torn-tail recovery identically to
/// [`super::frames::open`].
pub(crate) fn refresh_from<T>(
    file: &File,
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<(Vec<Frame>, u64, OpenReport), KernelError> {
    let file_len = file.metadata()?.len();
    let Scan {
        frames,
        end,
        bodies: _,
        corruption,
    } = scan_checked_from(
        file,
        file_len,
        rule,
        start_offset,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let discarded_tail_bytes = file_len.saturating_sub(end);
    let sidecar = if discarded_tail_bytes > 0 {
        let sidecar = save_tail(file, path, end, discarded_tail_bytes)?;
        file.set_len(end)?;
        file.sync_data()?;
        Some(sidecar)
    } else {
        None
    };
    Ok((
        frames,
        end,
        OpenReport {
            discarded_tail_bytes,
            discarded_tail_offset: end,
            sidecar,
        },
    ))
}

/// Opens the existing frame file at `path` for reading only, calls
/// `verify_file` on the opened handle and its metadata before reading any
/// frames, and scans only frames at or after `start_offset` once
/// `file_len >= start_offset` and `verify_boundary` returns `Ok(true)`. Never
/// creates, writes, copies, or truncates the file. Returns `Ok(None)` if the
/// prefix check fails, signaling the caller to fall back to a full byte-0
/// [`super::frames::read`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_from<T>(
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    verify_boundary: impl FnOnce(&File, u64) -> Result<bool, KernelError>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<ReadOnly<T>>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, false)?;
    verify_file(&file, &metadata)?;
    let file_len = metadata.len();
    if file_len < start_offset || !verify_boundary(&file, file_len)? {
        return Ok(None);
    }
    let scan = scan_checked_from(
        &file,
        file_len,
        rule,
        start_offset,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(Some(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    }))
}
