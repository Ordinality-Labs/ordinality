//! Append-only frame files, shared by M1's [`FileLogStorage`] and M2's
//! [`OpLogFile`] (M2 Requirement 4.7).
//!
//! A file is a sequence of frames:
//!
//! ```text
//! u32 BE length || body || u32 BE CRC32C of the body
//! ```
//!
//! [`append`] writes one frame and calls `sync_data` before it returns.
//! [`open`] reads the frames in order, checks each body with the caller's
//! decoder, and handles the bytes after the last good frame (the *tail*)
//! with M1's recovery rules, described in [`super::file`]: an unacknowledged
//! tail is copied to a sidecar `<log file name>.discarded-<unix-ms>-<offset>`,
//! which is synced before the log is truncated, and a damaged frame that isn't
//! part of such a tail is [`KernelError::Corrupt`] with nothing changed.
//! [`read`] applies the same checks to a file opened only for reading and
//! leaves an accepted tail where it is, so readers never change the file.
//!
//! **The strict tail rule** ([`TailRule::Strict`], M2 Requirements 4.9, 4.10).
//! M1's rule treats a length prefix damaged so that it points past the end of
//! the file as a torn final frame, and cuts every later frame off into the
//! sidecar. For a log that is a commit point, that loses acknowledged
//! records from view. Under the strict rule a tail is accepted only if it is
//! no longer than one maximum frame and no offset inside it starts a frame
//! whose length fits in the file and whose CRC32C is valid. Otherwise `open`
//! returns [`KernelError::Corrupt`] with the index of the first damaged frame,
//! and copies and truncates nothing. A frame with an empty body is not
//! counted: its CRC32C is 0, so every 8 zero bytes of a zero-filled tail
//! would look like one.
//!
//! [`FileLogStorage`]: super::FileLogStorage
//! [`OpLogFile`]: super::OpLogFile

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::clock::{Clock, SystemClock};
use crate::error::KernelError;
use crate::regular_file;

/// Bytes of the length prefix and of the CRC.
const PREFIX_LEN: u64 = 4;
const CRC_LEN: u64 = 4;

/// Bytes a frame adds to its body: the length prefix and the CRC.
pub(crate) const FRAME_OVERHEAD: u64 = PREFIX_LEN + CRC_LEN;

/// Most times a taken sidecar name is retried with a later timestamp.
const MAX_SIDECAR_ATTEMPTS: u32 = 1000;

/// What opening a file log found at the end of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenReport {
    /// Bytes removed from the end of the file because they were an
    /// unacknowledged tail. Zero when the file ended cleanly.
    pub discarded_tail_bytes: u64,
    /// Where the discarded tail started: the length of the log file after
    /// recovery. When nothing was discarded, the file's length.
    pub discarded_tail_offset: u64,
    /// The file that now holds the discarded bytes. `None` when nothing was discarded.
    pub sidecar: Option<PathBuf>,
}

/// What reading a file log without changing it found at the end of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadReport {
    /// Bytes after the last good frame that the tail rule accepts as an
    /// unacknowledged tail, left in the file. Zero when the file ended cleanly.
    pub unrecovered_tail_bytes: u64,
    /// Where that tail starts: the end of the last good frame.
    pub unrecovered_tail_offset: u64,
}

/// Where one frame starts and how long its body is.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Frame {
    pub(crate) offset: u64,
    pub(crate) len: u32,
}

/// How [`open`] treats the bytes after the last good frame.
#[derive(Debug, Clone, Copy)]
pub(crate) enum TailRule {
    /// M1's rule: any unacknowledged tail goes to a sidecar.
    M1,
    /// The Operation_Log's rule: as M1's, but a tail longer than `max_tail`
    /// bytes, or one that holds a frame with a valid CRC32C, is corruption.
    Strict {
        /// The longest tail accepted: one maximum frame, overhead included.
        max_tail: u64,
    },
}

/// Whether this log object can safely accept another append.
#[derive(Debug, Default)]
pub(crate) struct AppendState {
    rollback_uncertain: bool,
}

impl AppendState {
    fn refuse_if_uncertain(&self) -> Result<(), KernelError> {
        if self.rollback_uncertain {
            Err(KernelError::AppendStateUncertain)
        } else {
            Ok(())
        }
    }

    fn mark_uncertain(&mut self) {
        self.rollback_uncertain = true;
    }
}

/// A file opened by [`open`].
#[derive(Debug)]
pub(crate) struct Opened<T> {
    /// The file, open for reading and writing.
    pub(crate) file: File,
    /// Every good frame, in order.
    pub(crate) frames: Vec<Frame>,
    /// The end of the last good frame: where the next frame goes.
    pub(crate) end: u64,
    /// What the decoder returned for each good frame, in order.
    pub(crate) bodies: Vec<T>,
    /// What happened to the tail.
    pub(crate) report: OpenReport,
}

/// A file read by [`read`].
#[derive(Debug)]
pub(crate) struct ReadOnly<T> {
    /// Every good frame, in order.
    pub(crate) frames: Vec<Frame>,
    /// What the decoder returned for each good frame, in order.
    pub(crate) bodies: Vec<T>,
    /// The tail left in place.
    pub(crate) report: ReadReport,
}

/// A file read by [`read_prefix`].
#[derive(Debug)]
pub(crate) struct ReadPrefix<T> {
    /// What the decoder returned for each good frame before any corruption.
    pub(crate) bodies: Vec<T>,
    /// The accepted tail left in place.
    pub(crate) report: ReadReport,
    /// The first damaged frame, if the scan hit one.
    pub(crate) corruption: Option<u64>,
}

/// The number of frames, as a frame index.
pub(crate) fn frame_index(frames: &[Frame]) -> u64 {
    u64::try_from(frames.len()).unwrap_or(u64::MAX)
}

/// The size of a whole frame whose body is `len` bytes long.
fn frame_size(len: u32) -> u64 {
    PREFIX_LEN
        .saturating_add(u64::from(len))
        .saturating_add(CRC_LEN)
}

/// Whether every byte from `pos` to the end of the file is zero.
fn all_zero_from(reader: &mut BufReader<&File>, pos: u64) -> io::Result<bool> {
    reader.seek(SeekFrom::Start(pos))?;
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(true);
        }
        if buf.iter().take(n).any(|b| *b != 0) {
            return Ok(false);
        }
    }
}

/// The result of reading every frame of a file.
struct Scan<T> {
    frames: Vec<Frame>,
    /// The end of the last good frame. Everything after it is the tail or damage.
    end: u64,
    bodies: Vec<T>,
    /// The first damaged frame, if one stopped the scan.
    corruption: Option<u64>,
}

/// Reads every frame starting at `start_pos` (with global frame index starting
/// at `base_index`), stopping at an unacknowledged tail. A frame is good when
/// its CRC is valid and `decode` returns `Some`.
fn scan_from<T>(
    file: &File,
    start_pos: u64,
    base_index: u64,
    file_len: u64,
    decode: &mut impl FnMut(&[u8]) -> Option<T>,
) -> Result<Scan<T>, KernelError> {
    let mut reader = BufReader::new(file);
    if start_pos > 0 {
        reader.seek(SeekFrom::Start(start_pos))?;
    }
    let mut frames = Vec::new();
    let mut bodies = Vec::new();
    let mut corruption = None;
    let mut pos: u64 = start_pos;
    loop {
        let index = base_index.saturating_add(frame_index(&frames));
        let remaining = file_len.saturating_sub(pos);
        if remaining < PREFIX_LEN {
            break;
        }
        let mut prefix = [0u8; 4];
        reader.read_exact(&mut prefix)?;
        let len = u32::from_be_bytes(prefix);
        let size = frame_size(len);
        // The declared size is checked against the file before anything is
        // allocated, so a hostile prefix can't ask for more than the file holds.
        if size > remaining {
            break;
        }
        let mut body = vec![0u8; usize::try_from(len).map_err(|_| KernelError::Corrupt { index })?];
        reader.read_exact(&mut body)?;
        let mut crc = [0u8; 4];
        reader.read_exact(&mut crc)?;
        let end = pos.saturating_add(size);
        let crc_ok = crc32c::crc32c(&body) == u32::from_be_bytes(crc);
        if !crc_ok && end == file_len {
            break;
        }
        match crc_ok.then(|| decode(&body)).flatten() {
            Some(decoded) => {
                bodies.push(decoded);
                frames.push(Frame { offset: pos, len });
                pos = end;
            }
            // Damage, unless everything from here on is zero: then it is a
            // zero-filled tail that was never acknowledged.
            None if all_zero_from(&mut reader, pos)? => break,
            None => {
                corruption = Some(index);
                break;
            }
        }
    }
    Ok(Scan {
        frames,
        end: pos,
        bodies,
        corruption,
    })
}

/// Validates a single frame at `frame_offset..expected_end`, checking its
/// length prefix, CRC32C, and `check_body`. Returns `Ok(false)` on any
/// structural, EOF, CRC, or predicate mismatch.
fn validate_tail_frame(
    file: &File,
    frame_offset: u64,
    expected_end: u64,
    check_body: impl FnOnce(&[u8]) -> bool,
) -> Result<bool, KernelError> {
    if expected_end <= frame_offset {
        return Ok(false);
    }
    let frame_len = expected_end.saturating_sub(frame_offset);
    if frame_len < FRAME_OVERHEAD {
        return Ok(false);
    }
    let expected_body_len = frame_len.saturating_sub(FRAME_OVERHEAD);
    let Ok(expected_len_u32) = u32::try_from(expected_body_len) else {
        return Ok(false);
    };
    let Ok(body_len_usize) = usize::try_from(expected_len_u32) else {
        return Ok(false);
    };
    let mut reader = file;
    reader.seek(SeekFrom::Start(frame_offset))?;
    let mut prefix = [0u8; 4];
    match reader.read_exact(&mut prefix) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    if u32::from_be_bytes(prefix) != expected_len_u32 {
        return Ok(false);
    }
    let mut body = vec![0u8; body_len_usize];
    match reader.read_exact(&mut body) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    let mut crc = [0u8; 4];
    match reader.read_exact(&mut crc) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    if crc32c::crc32c(&body) != u32::from_be_bytes(crc) {
        return Ok(false);
    }
    Ok(check_body(&body))
}

/// Whether some offset in `tail` starts a frame with a non-empty body that
/// fits in `tail` and whose CRC32C is valid.
///
/// Each offset costs at most one CRC over the rest of the tail, and the tail
/// is at most one maximum frame long, so the worst case is bounded.
fn hides_a_frame(tail: &[u8]) -> bool {
    let mut rest = tail;
    while let Some((prefix, after)) = rest.split_first_chunk::<4>() {
        let len = usize::try_from(u32::from_be_bytes(*prefix)).unwrap_or(usize::MAX);
        let valid = len > 0
            && after.split_at_checked(len).is_some_and(|(body, after)| {
                after
                    .split_first_chunk::<4>()
                    .is_some_and(|(crc, _)| crc32c::crc32c(body) == u32::from_be_bytes(*crc))
            });
        if valid {
            return true;
        }
        rest = rest.get(1..).unwrap_or_default();
    }
    false
}

/// Whether the strict rule accepts the tail from `start` to `file_len`.
fn strict_tail_ok(file: &File, start: u64, file_len: u64, max_tail: u64) -> io::Result<bool> {
    let tail_len = file_len.saturating_sub(start);
    if tail_len > max_tail {
        return Ok(false);
    }
    let Ok(n) = usize::try_from(tail_len) else {
        return Ok(false);
    };
    let mut tail = vec![0u8; n];
    let mut reader = file;
    reader.seek(SeekFrom::Start(start))?;
    reader.read_exact(&mut tail)?;
    Ok(!hides_a_frame(&tail))
}

/// Scans `file` starting at `start_pos` (with global frame index `base_index`)
/// and applies `rule`'s corruption boundary without changing anything.
/// Returns the scan and the file's length.
fn scan_checked_from<T>(
    file: &File,
    start_pos: u64,
    base_index: u64,
    rule: TailRule,
    decode: &mut impl FnMut(&[u8]) -> Option<T>,
) -> Result<(Scan<T>, u64), KernelError> {
    let file_len = file.metadata()?.len();
    let mut scanned = scan_from(file, start_pos, base_index, file_len, decode)?;
    if scanned.corruption.is_none() {
        if let TailRule::Strict { max_tail } = rule {
            if file_len > scanned.end && !strict_tail_ok(file, scanned.end, file_len, max_tail)? {
                scanned.corruption = Some(base_index.saturating_add(frame_index(&scanned.frames)));
            }
        }
    }
    Ok((scanned, file_len))
}

/// Scans `file` from offset 0 and applies `rule`'s corruption boundary without
/// changing anything. Returns the scan and the file's length.
fn scan_checked<T>(
    file: &File,
    rule: TailRule,
    decode: &mut impl FnMut(&[u8]) -> Option<T>,
) -> Result<(Scan<T>, u64), KernelError> {
    scan_checked_from(file, 0, 0, rule, decode)
}

/// Opens the existing frame file at `path` for reading only and scans it.
fn scan_file<T>(
    path: &Path,
    rule: TailRule,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<(Scan<T>, u64), KernelError> {
    let file = regular_file::open(path, false)?;
    scan_checked(&file, rule, &mut decode)
}

/// The report of a read-only scan that ended at `end` in a file of `file_len` bytes.
fn read_report(end: u64, file_len: u64, corruption: Option<u64>) -> ReadReport {
    ReadReport {
        unrecovered_tail_bytes: if corruption.is_none() {
            file_len.saturating_sub(end)
        } else {
            0
        },
        unrecovered_tail_offset: end,
    }
}

/// The directory a sidecar for the log at `path` goes in.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Makes a new directory entry durable. Windows offers no portable way to fsync a directory.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// `<log file name>.discarded-<unix-ms>-<offset>`, next to the log.
fn sidecar_path(log_path: &Path, unix_ms: u64, offset: u64) -> PathBuf {
    let mut name = log_path
        .file_name()
        .map_or_else(|| OsString::from("log"), OsString::from);
    name.push(format!(".discarded-{unix_ms}-{offset}"));
    log_path.with_file_name(name)
}

/// Copies `len` bytes of `file` from `offset` to `out`.
fn copy_tail(file: &File, offset: u64, len: u64, out: &mut File) -> io::Result<()> {
    let mut src = file;
    src.seek(SeekFrom::Start(offset))?;
    if io::copy(&mut src.take(len), out)? == len {
        Ok(())
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Copies the tail of `file` to a new sidecar and makes the copy durable.
/// A half-written sidecar is removed again (best effort).
fn save_tail(file: &File, log_path: &Path, offset: u64, len: u64) -> Result<PathBuf, KernelError> {
    let mut unix_ms = SystemClock.now();
    let mut attempts: u32 = 0;
    let (path, mut sidecar) = loop {
        let path = sidecar_path(log_path, unix_ms, offset);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(f) => break (path, f),
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_SIDECAR_ATTEMPTS =>
            {
                unix_ms = unix_ms.saturating_add(1);
                attempts = attempts.saturating_add(1);
            }
            Err(e) => return Err(e.into()),
        }
    };
    let saved = copy_tail(file, offset, len, &mut sidecar)
        .and_then(|()| sidecar.sync_data())
        .and_then(|()| sync_dir(parent_dir(&path)));
    if let Err(e) = saved {
        drop(sidecar);
        let _ = fs::remove_file(&path);
        return Err(e.into());
    }
    Ok(path)
}

/// Opens the frame file at `path`, creating an empty file if there is none,
/// and reads every frame, keeping what `decode` returns for each good one.
///
/// A tail the `rule` accepts is copied to a sidecar, then truncated away and
/// reported. Nothing is deleted without a copy.
///
/// - [`KernelError::Corrupt`] with the index of the first damaged frame that
///   is not part of an accepted tail. The file is left as it was and no
///   sidecar is made.
/// - [`KernelError::Io`] if the file can't be opened, read or truncated, or
///   the sidecar can't be written. If the sidecar can't be written the file
///   is left as it was.
pub(crate) fn open<T>(
    path: &Path,
    rule: TailRule,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Opened<T>, KernelError> {
    let file = regular_file::open(path, true)?;
    let (
        Scan {
            frames,
            end,
            bodies,
            corruption,
        },
        file_len,
    ) = scan_checked(&file, rule, &mut decode)?;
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

/// Opens the existing frame file at `path` for reading only and reads every
/// frame, keeping what `decode` returns for each good one. The file is never
/// created, written, copied or truncated.
///
/// A tail the `rule` accepts is left in place and reported; the frames
/// returned are the ones [`open`] would keep. A tail or frame the `rule`
/// refuses is [`KernelError::Corrupt`], as for [`open`]. [`KernelError::Io`]
/// if the file is missing or can't be read.
pub(crate) fn read<T>(
    path: &Path,
    rule: TailRule,
    decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<ReadOnly<T>, KernelError> {
    let (scan, file_len) = scan_file(path, rule, decode)?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(ReadOnly {
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    })
}

/// Validates an anchor at `end_offset` (`frame_count` frames, last frame
/// starting at `tail_frame_offset`) and opens the frame file for reading and
/// writing, scanning only frames appended after `end_offset`.
///
/// Returns `Ok(None)` when the file is shorter than `end_offset` or the tail
/// frame at `tail_frame_offset..end_offset` fails validation, so the caller can
/// fall back to a full [`open`] from offset 0.
pub(crate) fn open_from_offset<T>(
    path: &Path,
    end_offset: u64,
    frame_count: u64,
    tail_frame_offset: u64,
    rule: TailRule,
    check_tail_body: impl FnOnce(&[u8]) -> bool,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<Opened<T>>, KernelError> {
    let file = regular_file::open(path, true)?;
    let file_len = file.metadata()?.len();
    if file_len < end_offset {
        return Ok(None);
    }
    if frame_count == 0 {
        if end_offset != 0 || tail_frame_offset != 0 {
            return Ok(None);
        }
    } else if !validate_tail_frame(&file, tail_frame_offset, end_offset, check_tail_body)? {
        return Ok(None);
    }
    let (
        Scan {
            frames,
            end,
            bodies,
            corruption,
        },
        file_len,
    ) = scan_checked_from(&file, end_offset, frame_count, rule, &mut decode)?;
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

/// Validates an anchor at `end_offset` and reads only frames appended after
/// `end_offset` without modifying the file. Returns `Ok(None)` on anchor
/// mismatch so the caller can fall back to [`read`] from offset 0.
pub(crate) fn read_from_offset<T>(
    path: &Path,
    end_offset: u64,
    frame_count: u64,
    tail_frame_offset: u64,
    rule: TailRule,
    check_tail_body: impl FnOnce(&[u8]) -> bool,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<ReadOnly<T>>, KernelError> {
    let file = regular_file::open(path, false)?;
    let file_len = file.metadata()?.len();
    if file_len < end_offset {
        return Ok(None);
    }
    if frame_count == 0 {
        if end_offset != 0 || tail_frame_offset != 0 {
            return Ok(None);
        }
    } else if !validate_tail_frame(&file, tail_frame_offset, end_offset, check_tail_body)? {
        return Ok(None);
    }
    let (scan, file_len) = scan_checked_from(&file, end_offset, frame_count, rule, &mut decode)?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(Some(ReadOnly {
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    }))
}

/// Opens the existing frame file at `path` for reading only and returns the
/// decoded prefix before the first corruption boundary, with that boundary.
/// The file is never created, written, copied or truncated. This is for audit
/// readers that must inspect the good prefix even when [`read`] fails.
pub(crate) fn read_prefix<T>(
    path: &Path,
    rule: TailRule,
    decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<ReadPrefix<T>, KernelError> {
    let (scan, file_len) = scan_file(path, rule, decode)?;
    let corruption = scan.corruption;
    Ok(ReadPrefix {
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, corruption),
        corruption,
    })
}

/// Reads the frame whose body is `len` bytes long from the reader's position
/// and returns the body. A different length prefix, a short read or a bad
/// CRC is [`KernelError::Corrupt`] for `index`.
pub(crate) fn read_frame<R: Read>(
    reader: &mut R,
    index: u64,
    len: u32,
) -> Result<Vec<u8>, KernelError> {
    let corrupt = KernelError::Corrupt { index };
    let to_error = |e: io::Error| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            KernelError::Corrupt { index }
        } else {
            KernelError::Io(e)
        }
    };
    let mut prefix = [0u8; 4];
    reader.read_exact(&mut prefix).map_err(to_error)?;
    if u32::from_be_bytes(prefix) != len {
        return Err(corrupt);
    }
    let mut body = vec![0u8; usize::try_from(len).map_err(|_| KernelError::Corrupt { index })?];
    reader.read_exact(&mut body).map_err(to_error)?;
    let mut crc = [0u8; 4];
    reader.read_exact(&mut crc).map_err(to_error)?;
    if crc32c::crc32c(&body) != u32::from_be_bytes(crc) {
        return Err(corrupt);
    }
    Ok(body)
}

/// The frame for `body`, and the body's length.
fn encode_frame(body: &[u8]) -> Result<(Vec<u8>, u32), KernelError> {
    let len = u32::try_from(body.len())
        .map_err(|_| KernelError::InvalidParams("frame body is longer than u32::MAX bytes"))?;
    let mut frame = Vec::with_capacity(body.len().saturating_add(8));
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(body);
    frame.extend_from_slice(&crc32c::crc32c(body).to_be_bytes());
    Ok((frame, len))
}

/// The small file interface an append needs. Tests implement it with fault
/// injection; production uses [`File`].
pub(crate) trait AppendIo {
    fn seek_to(&mut self, offset: u64) -> io::Result<()>;
    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()>;
    fn sync_data(&mut self) -> io::Result<()>;
    fn truncate(&mut self, len: u64) -> io::Result<()>;
}

impl AppendIo for File {
    fn seek_to(&mut self, offset: u64) -> io::Result<()> {
        self.seek(SeekFrom::Start(offset)).map(|_| ())
    }

    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        self.write_all(frame)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        File::sync_data(self)
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.set_len(len)
    }
}

/// Writes `frame` at `offset` and flushes it to stable storage.
fn write_durably(file: &mut impl AppendIo, offset: u64, frame: &[u8]) -> io::Result<()> {
    file.seek_to(offset)?;
    file.write_frame(frame)?;
    file.sync_data()
}

/// Restores the acknowledged prefix after a failed append. Both the
/// truncation and its flush must succeed: without the first the tail is still
/// visible, and without the second a power cut can still expose it.
fn rollback_append(file: &mut impl AppendIo, start: u64) -> io::Result<()> {
    file.truncate(start)?;
    file.sync_data()
}

/// Appends a frame holding `body` at `end` and `sync_data`s it before
/// returning, then records it in `frames` and moves `end` past it. If the
/// write or the sync fails, the file is cut back to `end` and the rollback is
/// flushed. A rollback failure poisons `state`: the in-memory prefix is still
/// valid, but whether the failed frame is present on disk is unknown, so no
/// later append is safe until the log is reopened and replayed.
pub(crate) fn append(
    file: &mut impl AppendIo,
    frames: &mut Vec<Frame>,
    end: &mut u64,
    state: &mut AppendState,
    body: &[u8],
) -> Result<(), KernelError> {
    state.refuse_if_uncertain()?;
    let (frame, len) = encode_frame(body)?;
    let start = *end;
    let frame_len =
        u64::try_from(frame.len()).map_err(|_| KernelError::InvalidParams("frame is too long"))?;
    let new_end = start
        .checked_add(frame_len)
        .ok_or(KernelError::InvalidParams("log file is too long"))?;
    if let Err(source) = write_durably(file, start, &frame) {
        if let Err(rollback) = rollback_append(file, start) {
            state.mark_uncertain();
            return Err(KernelError::AppendRollbackUncertain { source, rollback });
        }
        return Err(source.into());
    }
    frames.push(Frame { offset: start, len });
    *end = new_end;
    Ok(())
}

/// Appends every body in `bodies` as contiguous frames starting at `end` with
/// one `seek_to`, one `write_frame`, and one `sync_data` call. `frames` and
/// `end` are updated only after `sync_data` succeeds. If the write or sync
/// fails, the file is cut back to the pre-batch offset and that rollback is
/// flushed; a rollback failure poisons `state` exactly as in [`append`].
pub(crate) fn append_batch(
    file: &mut impl AppendIo,
    frames: &mut Vec<Frame>,
    end: &mut u64,
    state: &mut AppendState,
    bodies: &[impl AsRef<[u8]>],
) -> Result<(), KernelError> {
    state.refuse_if_uncertain()?;
    if bodies.is_empty() {
        return Ok(());
    }
    let batch_start = *end;
    let mut total_bytes: usize = 0;
    for body in bodies {
        let frame_bytes = body.as_ref().len().saturating_add(8);
        total_bytes = total_bytes.saturating_add(frame_bytes);
    }
    let mut buf = Vec::with_capacity(total_bytes);
    let mut pending_frames = Vec::with_capacity(bodies.len());
    let mut offset = batch_start;
    for body in bodies {
        let body = body.as_ref();
        let len = u32::try_from(body.len())
            .map_err(|_| KernelError::InvalidParams("frame body is longer than u32::MAX bytes"))?;
        let frame_len = frame_size(len);
        let next_offset = offset
            .checked_add(frame_len)
            .ok_or(KernelError::InvalidParams("log file is too long"))?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(body);
        buf.extend_from_slice(&crc32c::crc32c(body).to_be_bytes());
        pending_frames.push(Frame { offset, len });
        offset = next_offset;
    }
    if let Err(source) = write_durably(file, batch_start, &buf) {
        if let Err(rollback) = rollback_append(file, batch_start) {
            state.mark_uncertain();
            return Err(KernelError::AppendRollbackUncertain { source, rollback });
        }
        return Err(source.into());
    }
    frames.extend(pending_frames);
    *end = offset;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::test_dir::TestDir;

    fn frame(body: &[u8]) -> Vec<u8> {
        encode_frame(body).unwrap().0
    }

    /// A `File` wrapper whose write, flush and rollback operations fail on
    /// demand. Failures here are simulated operating-system errors, not
    /// physical power-loss evidence.
    struct FaultFile {
        file: File,
        write_error_after: Option<usize>,
        fail_sync_calls: std::collections::BTreeSet<usize>,
        sync_calls: usize,
        fail_truncate: bool,
    }

    impl FaultFile {
        fn new(file: File) -> Self {
            Self {
                file,
                write_error_after: None,
                fail_sync_calls: std::collections::BTreeSet::new(),
                sync_calls: 0,
                fail_truncate: false,
            }
        }

        fn injected(message: &'static str) -> io::Error {
            io::Error::other(message)
        }
    }

    impl AppendIo for FaultFile {
        fn seek_to(&mut self, offset: u64) -> io::Result<()> {
            self.file.seek(SeekFrom::Start(offset)).map(|_| ())
        }

        fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
            if let Some(keep) = self.write_error_after.take() {
                self.file.write_all(&frame[..keep])?;
                return Err(Self::injected("injected write failure"));
            }
            self.file.write_all(frame)
        }

        fn sync_data(&mut self) -> io::Result<()> {
            self.sync_calls = self.sync_calls.saturating_add(1);
            if self.fail_sync_calls.remove(&self.sync_calls) {
                return Err(Self::injected("injected sync failure"));
            }
            self.file.sync_data()
        }

        fn truncate(&mut self, len: u64) -> io::Result<()> {
            if self.fail_truncate {
                return Err(Self::injected("injected truncation failure"));
            }
            self.file.set_len(len)
        }
    }

    fn first_frame_file(path: &Path) -> (FaultFile, Vec<Frame>, u64, AppendState) {
        let mut opened = open(path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
        let mut state = AppendState::default();
        append(
            &mut opened.file,
            &mut opened.frames,
            &mut opened.end,
            &mut state,
            b"first",
        )
        .unwrap();
        (
            FaultFile::new(opened.file),
            opened.frames,
            opened.end,
            state,
        )
    }

    #[test]
    fn a_write_failure_with_a_durable_rollback_can_be_retried() {
        let dir = TestDir::new("frames-write-failure");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        let bytes_before = fs::read(&path).unwrap();
        file.write_error_after = Some(5);

        let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), bytes_before);
        assert_eq!(frames.len(), 1);

        append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap();
        let reread = read(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
        assert_eq!(reread.bodies, vec![b"first".to_vec(), b"second".to_vec()]);
    }

    #[test]
    fn a_sync_failure_with_a_durable_rollback_can_be_retried() {
        let dir = TestDir::new("frames-sync-failure");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        let bytes_before = fs::read(&path).unwrap();
        file.fail_sync_calls.insert(1);

        let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), bytes_before);

        append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap();
        assert_eq!(frames.len(), 2);
    }

    #[test]
    fn rollback_truncation_failure_poisons_the_log_until_reopen() {
        let dir = TestDir::new("frames-truncate-failure");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        file.write_error_after = Some(5);
        file.fail_truncate = true;

        let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
        assert!(
            matches!(err, KernelError::AppendRollbackUncertain { .. }),
            "{err:?}"
        );
        assert_eq!(frames.len(), 1);
        let with_tail = fs::read(&path).unwrap();
        assert!(
            with_tail.len() > end as usize,
            "the simulated truncation failed"
        );

        let err = append(&mut file, &mut frames, &mut end, &mut state, b"third").unwrap_err();
        assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");
        assert_eq!(
            fs::read(&path).unwrap(),
            with_tail,
            "a poisoned log must not write"
        );

        drop(file);
        let reopened = open(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
        assert_eq!(reopened.bodies, vec![b"first".to_vec()]);
        assert!(reopened.report.discarded_tail_bytes > 0);
        assert!(reopened.report.sidecar.is_some());
    }

    #[test]
    fn rollback_sync_failure_poisons_even_when_the_prefix_is_visible() {
        let dir = TestDir::new("frames-rollback-sync-failure");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        let clean = fs::read(&path).unwrap();
        file.write_error_after = Some(5);
        file.fail_sync_calls.insert(1);

        let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
        assert!(
            matches!(err, KernelError::AppendRollbackUncertain { .. }),
            "{err:?}"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            clean,
            "truncation itself succeeded"
        );
        let err = append(&mut file, &mut frames, &mut end, &mut state, b"third").unwrap_err();
        assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");
    }

    #[test]
    fn a_complete_frame_left_by_failed_rollback_is_replayed_on_reopen() {
        let dir = TestDir::new("frames-complete-uncertain");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        file.fail_sync_calls.insert(1);
        file.fail_truncate = true;

        let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
        assert!(
            matches!(err, KernelError::AppendRollbackUncertain { .. }),
            "{err:?}"
        );
        let err = append(&mut file, &mut frames, &mut end, &mut state, b"other").unwrap_err();
        assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");

        drop(file);
        let reopened = open(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
        assert_eq!(
            reopened.bodies,
            vec![b"first".to_vec(), b"second".to_vec()],
            "a complete valid frame is indistinguishable from an acknowledged one"
        );
        assert_eq!(reopened.report.discarded_tail_bytes, 0);
    }

    #[test]
    fn sync_and_rollback_sync_failures_are_reported_with_both_causes() {
        let dir = TestDir::new("frames-two-sync-failures");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        file.fail_sync_calls.insert(1);
        file.fail_sync_calls.insert(2);

        let err = append(&mut file, &mut frames, &mut end, &mut state, b"second").unwrap_err();
        match err {
            KernelError::AppendRollbackUncertain { source, rollback } => {
                assert_eq!(source.to_string(), "injected sync failure");
                assert_eq!(rollback.to_string(), "injected sync failure");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn hidden_frames_are_found_at_any_offset() {
        let good = frame(b"abc");
        assert!(hides_a_frame(&good));
        for junk in [0usize, 1, 5, 17] {
            let mut tail = vec![0xa5; junk];
            tail.extend_from_slice(&good);
            tail.extend_from_slice(&[0x11; 3]);
            assert!(hides_a_frame(&tail), "{junk}");
        }
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(!hides_a_frame(&bad));
        // A cut-off frame and zeros hide nothing; an empty body doesn't count.
        assert!(!hides_a_frame(&good[..good.len() - 1]));
        assert!(!hides_a_frame(&[0; 100]));
        assert!(!hides_a_frame(&frame(b"")));
        assert!(!hides_a_frame(&[]));
    }

    #[test]
    fn append_batch_writes_all_frames_with_one_sync_and_exact_wire_format() {
        let dir = TestDir::new("frames-batch-ok");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        let expected_before = fs::read(&path).unwrap();

        let batch = [
            b"second".as_slice(),
            b"third".as_slice(),
            b"fourth".as_slice(),
        ];
        append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap();

        assert_eq!(file.sync_calls, 1, "one sync_data for the whole batch");
        assert_eq!(frames.len(), 4);

        let mut expected = expected_before;
        for body in batch {
            expected.extend_from_slice(&frame(body));
        }
        assert_eq!(fs::read(&path).unwrap(), expected);
        assert_eq!(end, expected.len() as u64);

        let reread = read(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
        assert_eq!(
            reread.bodies,
            vec![
                b"first".to_vec(),
                b"second".to_vec(),
                b"third".to_vec(),
                b"fourth".to_vec(),
            ]
        );
    }

    #[test]
    fn append_batch_write_failure_truncates_entire_batch_and_allows_retry() {
        let dir = TestDir::new("frames-batch-write-fail");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        let bytes_before = fs::read(&path).unwrap();
        let end_before = end;
        // Cut partway through the second frame of the batch.
        file.write_error_after = Some(frame(b"second").len() + 3);

        let batch = [b"second".as_slice(), b"third".as_slice()];
        let err = append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), bytes_before);
        assert_eq!(frames.len(), 1);
        assert_eq!(end, end_before);

        append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap();
        let reread = read(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
        assert_eq!(
            reread.bodies,
            vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
        );
    }

    #[test]
    fn append_batch_sync_failure_truncates_entire_batch_and_allows_retry() {
        let dir = TestDir::new("frames-batch-sync-fail");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        let bytes_before = fs::read(&path).unwrap();
        let end_before = end;
        file.fail_sync_calls.insert(1);

        let batch = [b"second".as_slice(), b"third".as_slice()];
        let err = append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), bytes_before);
        assert_eq!(frames.len(), 1);
        assert_eq!(end, end_before);

        append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap();
        assert_eq!(frames.len(), 3);
        let reread = read(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
        assert_eq!(
            reread.bodies,
            vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
        );
    }

    #[test]
    fn append_batch_rollback_truncation_failure_poisons_state() {
        let dir = TestDir::new("frames-batch-truncate-fail");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        let end_before = end;
        file.write_error_after = Some(5);
        file.fail_truncate = true;

        let batch = [b"second".as_slice(), b"third".as_slice()];
        let err = append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap_err();
        assert!(
            matches!(err, KernelError::AppendRollbackUncertain { .. }),
            "{err:?}"
        );
        assert_eq!(frames.len(), 1);
        assert_eq!(end, end_before);
        let with_tail = fs::read(&path).unwrap();
        assert!(with_tail.len() > end as usize);

        let err =
            append_batch(&mut file, &mut frames, &mut end, &mut state, &[b"fourth"]).unwrap_err();
        assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");
        let err = append(&mut file, &mut frames, &mut end, &mut state, b"fourth").unwrap_err();
        assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), with_tail);

        drop(file);
        let reopened = open(&path, TailRule::M1, |body| Some(body.to_vec())).unwrap();
        assert_eq!(reopened.bodies, vec![b"first".to_vec()]);
        assert!(reopened.report.discarded_tail_bytes > 0);
        assert!(reopened.report.sidecar.is_some());
    }

    #[test]
    fn append_batch_rollback_sync_failure_poisons_state() {
        let dir = TestDir::new("frames-batch-rollback-sync-fail");
        let path = dir.path().join("log");
        let (mut file, mut frames, mut end, mut state) = first_frame_file(&path);
        let clean = fs::read(&path).unwrap();
        file.fail_sync_calls.insert(1);
        file.fail_sync_calls.insert(2);

        let batch = [b"second".as_slice(), b"third".as_slice()];
        let err = append_batch(&mut file, &mut frames, &mut end, &mut state, &batch).unwrap_err();
        assert!(
            matches!(err, KernelError::AppendRollbackUncertain { .. }),
            "{err:?}"
        );
        assert_eq!(frames.len(), 1);
        assert_eq!(fs::read(&path).unwrap(), clean);

        let err =
            append_batch(&mut file, &mut frames, &mut end, &mut state, &[b"fourth"]).unwrap_err();
        assert!(matches!(err, KernelError::AppendStateUncertain), "{err:?}");
    }
}
