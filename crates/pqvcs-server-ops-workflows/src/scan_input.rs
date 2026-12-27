//! Scanner inputs (task 5.8): logical byte reconstruction, bounded window
//! overlap, declared binary/UTF-16 coverage and a split-boundary oracle.
//!
//! This module is pure and runs no detector. It prepares the bytes a detector
//! sees and decides which match spans the window plan can cover. Nothing here
//! copies input bytes into an error, a `Debug` string or a window description,
//! so no secret reaches output (requirements 10.4 and 10.6).
//!
//! Coverage is declared, never guessed past the byte-order mark. UTF-16 input
//! needs a BOM and is transcoded to UTF-8; malformed UTF-16 is refused with the
//! byte position, never scanned as clean. Everything else that is not valid
//! NUL-free UTF-8 is [`Coverage::Binary`] and scanned as raw bytes.
//!
//! shortcut: the window plan is materialized as a `Vec`, bounded by
//! [`MAX_WINDOWS`]; stream it when a detector needs inputs above 16 MiB.

use std::fmt;

use crate::rule_manifest::MAX_OVERLAP_BYTES;

/// Largest logical input in bytes.
pub const MAX_LOGICAL_BYTES: usize = 16 * 1024 * 1024;
/// Largest number of windows in one plan.
pub const MAX_WINDOWS: usize = 65_536;

/// How the detector sees the input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Coverage {
    /// Valid NUL-free UTF-8, scanned as is.
    Utf8,
    /// UTF-16 little endian with BOM, scanned as transcoded UTF-8.
    Utf16Le,
    /// UTF-16 big endian with BOM, scanned as transcoded UTF-8.
    Utf16Be,
    /// Anything else, scanned as raw bytes.
    Binary,
}

/// Why an input or plan was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScanInputErrorKind {
    /// Input exceeds [`MAX_LOGICAL_BYTES`].
    TooLarge,
    /// Window size is zero.
    EmptyWindow,
    /// Overlap exceeds the manifest limit of 4,096 bytes.
    OverlapTooLarge,
    /// Overlap is not smaller than the window.
    OverlapNotBelowWindow,
    /// The plan would need more than [`MAX_WINDOWS`] windows.
    TooManyWindows,
    /// A rule span is longer than the overlap, so a boundary could split it.
    SpanExceedsOverlap,
    /// A span lies outside the input.
    SpanOutOfRange,
    /// UTF-16 input has an odd byte length.
    Utf16OddLength,
    /// UTF-16 input has an unpaired surrogate.
    Utf16Unpaired,
}

/// A refusal with a numeric position only (never input bytes). The position is
/// the byte offset for UTF-16 and range errors and the offending limit or
/// length for the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScanInputError {
    /// What was refused.
    pub kind: ScanInputErrorKind,
    /// Where, as described on the type.
    pub position: u64,
}

impl ScanInputError {
    #[doc(hidden)]
    pub const fn new(kind: ScanInputErrorKind, position: u64) -> Self {
        Self { kind, position }
    }
}

impl fmt::Display for ScanInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} at {}", self.kind, self.position)
    }
}

impl std::error::Error for ScanInputError {}

/// Logical bytes a detector scans. `Debug` shows coverage and length only.
#[derive(Clone, PartialEq, Eq)]
pub struct LogicalInput {
    coverage: Coverage,
    bytes: Vec<u8>,
}

impl fmt::Debug for LogicalInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogicalInput")
            .field("coverage", &self.coverage)
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl LogicalInput {
    /// Declared coverage.
    pub const fn coverage(&self) -> Coverage {
        self.coverage
    }

    /// The bytes the detector scans.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// One window as a half-open byte range of the logical input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Window {
    /// First byte, inclusive.
    pub start: usize,
    /// One past the last byte.
    pub end: usize,
}

#[doc(hidden)]
pub fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Concatenates `chunks` into one logical byte string, bounded by
/// [`MAX_LOGICAL_BYTES`]. The error position is the total that would result.
pub fn reconstruct(chunks: &[&[u8]]) -> Result<Vec<u8>, ScanInputError> {
    let mut total = 0usize;
    for chunk in chunks {
        total = total.saturating_add(chunk.len());
        if total > MAX_LOGICAL_BYTES {
            return Err(ScanInputError::new(
                ScanInputErrorKind::TooLarge,
                to_u64(total),
            ));
        }
    }
    let mut out = Vec::with_capacity(total);
    for chunk in chunks {
        out.extend_from_slice(chunk);
    }
    Ok(out)
}

/// Declares the coverage of reconstructed bytes. Only a BOM selects UTF-16.
pub fn detect_coverage(raw: &[u8]) -> Coverage {
    match raw {
        [0xff, 0xfe, ..] => Coverage::Utf16Le,
        [0xfe, 0xff, ..] => Coverage::Utf16Be,
        _ if !raw.contains(&0) && std::str::from_utf8(raw).is_ok() => Coverage::Utf8,
        _ => Coverage::Binary,
    }
}

fn transcode_utf16(raw: &[u8], big_endian: bool) -> Result<Vec<u8>, ScanInputError> {
    let body = raw.get(2..).unwrap_or_default();
    if body.len() % 2 != 0 {
        return Err(ScanInputError::new(
            ScanInputErrorKind::Utf16OddLength,
            to_u64(raw.len()),
        ));
    }
    let units = body.as_chunks::<2>().0.iter().map(|pair| {
        if big_endian {
            u16::from_be_bytes(*pair)
        } else {
            u16::from_le_bytes(*pair)
        }
    });
    let mut out = Vec::with_capacity(body.len());
    let mut position = 2usize;
    let mut utf8 = [0u8; 4];
    for decoded in char::decode_utf16(units) {
        let ch = decoded.map_err(|_| {
            ScanInputError::new(ScanInputErrorKind::Utf16Unpaired, to_u64(position))
        })?;
        out.extend_from_slice(ch.encode_utf8(&mut utf8).as_bytes());
        position = position.saturating_add(ch.len_utf16().saturating_mul(2));
    }
    Ok(out)
}

/// Builds the logical input from reconstructed raw bytes.
pub fn logical_input(raw: &[u8]) -> Result<LogicalInput, ScanInputError> {
    if raw.len() > MAX_LOGICAL_BYTES {
        return Err(ScanInputError::new(
            ScanInputErrorKind::TooLarge,
            to_u64(raw.len()),
        ));
    }
    let coverage = detect_coverage(raw);
    let bytes = match coverage {
        Coverage::Utf16Le => transcode_utf16(raw, false)?,
        Coverage::Utf16Be => transcode_utf16(raw, true)?,
        Coverage::Utf8 | Coverage::Binary => raw.to_vec(),
    };
    Ok(LogicalInput { coverage, bytes })
}

/// Plans windows of `window` bytes over `len` bytes where each window shares
/// `overlap` bytes with the previous one. `overlap` must not exceed
/// [`MAX_OVERLAP_BYTES`] (the rule manifest limit) and must be below `window`.
pub fn plan_windows(
    len: usize,
    window: usize,
    overlap: u64,
) -> Result<Vec<Window>, ScanInputError> {
    if window == 0 {
        return Err(ScanInputError::new(ScanInputErrorKind::EmptyWindow, 0));
    }
    if overlap > MAX_OVERLAP_BYTES {
        return Err(ScanInputError::new(
            ScanInputErrorKind::OverlapTooLarge,
            overlap,
        ));
    }
    let overlap_len = usize::try_from(overlap).unwrap_or(usize::MAX);
    let Some(step) = window.checked_sub(overlap_len).filter(|s| *s > 0) else {
        return Err(ScanInputError::new(
            ScanInputErrorKind::OverlapNotBelowWindow,
            overlap,
        ));
    };
    let mut windows = Vec::new();
    let mut start = 0usize;
    while start < len {
        if windows.len() >= MAX_WINDOWS {
            return Err(ScanInputError::new(
                ScanInputErrorKind::TooManyWindows,
                to_u64(MAX_WINDOWS),
            ));
        }
        let end = start.saturating_add(window).min(len);
        windows.push(Window { start, end });
        if end == len {
            break;
        }
        start = start.saturating_add(step);
    }
    Ok(windows)
}

/// Boundary oracle: the index of the first window that wholly contains the
/// span `[start, start + span_len)`, or the refusal that explains why no
/// guarantee exists. A span longer than `overlap` is refused with
/// `SpanExceedsOverlap` (position `overlap`) because a boundary could split it.
pub fn covering_window(
    windows: &[Window],
    overlap: u64,
    start: usize,
    span_len: usize,
) -> Result<usize, ScanInputError> {
    if to_u64(span_len) > overlap {
        return Err(ScanInputError::new(
            ScanInputErrorKind::SpanExceedsOverlap,
            overlap,
        ));
    }
    let end = start.saturating_add(span_len);
    windows
        .iter()
        .position(|w| w.start <= start && end <= w.end)
        .ok_or_else(|| ScanInputError::new(ScanInputErrorKind::SpanOutOfRange, to_u64(start)))
}
