//! Bounded, streaming line-ending-only detection for `ord status`.

use std::io::Read as _;

use pqvcs_kernel::chunk::{open_file, read_file, FileReader};
use pqvcs_kernel::history::EntryKind;

use super::{LazyStatusAttributes, LineEndings};
use crate::commands::file_search::{is_binary_content, BINARY_SNIFF_LEN};
use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::config::GitConfig;
use crate::git::convert::{self, Cleaned};
use crate::repo::Repo;
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

/// Maximum file size (in bytes) inspected for line-ending-only status hints,
/// matching `MAX_STAT_BLOB_BYTES` and `MAX_DIFFSTAT_BYTES`.
pub(super) const MAX_LINE_ENDINGS_BYTES: u64 = 1024 * 1024;

/// Classifies whether `old` -> `new` differs only by `\r\n` vs `\n` line
/// endings, without reading oversized files or binary chunk tails into RAM.
pub(super) fn line_endings(
    repo: &Repo,
    cache: &mut TreeCache<'_>,
    path: &[u8],
    old: &Entry,
    new: &Entry,
    git: Option<&mut LazyStatusAttributes<'_>>,
) -> Result<LineEndings, CliError> {
    let file_kind = |kind| matches!(kind, EntryKind::File | EntryKind::Executable);
    if !file_kind(old.kind) || !file_kind(new.kind) {
        return Ok(LineEndings::No);
    }
    let Ok(before_reader) = open_file(repo.store(), &old.target) else {
        return Ok(LineEndings::No);
    };
    let Ok(after_reader) = open_file(repo.store(), &new.target) else {
        return Ok(LineEndings::No);
    };
    if before_reader.total_length() > MAX_LINE_ENDINGS_BYTES
        || after_reader.total_length() > MAX_LINE_ENDINGS_BYTES
    {
        return Ok(LineEndings::No);
    }
    if !streams_differ_only_by_crlf(before_reader, after_reader) {
        return Ok(LineEndings::No);
    }
    if let Some(lazy) = git {
        if let Some((attrs, config)) = lazy.get(cache)? {
            let Ok(before) = read_file(repo.store(), &old.target) else {
                return Ok(LineEndings::Only);
            };
            let Ok(after) = read_file(repo.store(), &new.target) else {
                return Ok(LineEndings::Only);
            };
            if clean_removes_difference(attrs, config, path, &before, &after) == Some(true) {
                return Ok(LineEndings::GitIgnoresOnly);
            }
        }
    }
    Ok(LineEndings::Only)
}

/// Zero-heap-allocation byte comparator over two [`FileReader`] streams that
/// sniffs the leading [`BINARY_SNIFF_LEN`] bytes for NUL bytes, ignores
/// `\r\n` vs `\n` differences, and stops at the first non-CRLF mismatch.
fn streams_differ_only_by_crlf(before: FileReader<'_>, after: FileReader<'_>) -> bool {
    let mut left = CrlfStream::new(before);
    let mut right = CrlfStream::new(after);
    let mut saw_crlf_diff = false;
    loop {
        let Ok(a) = left.next_normalized() else {
            return false;
        };
        let Ok(b) = right.next_normalized() else {
            return false;
        };
        match (a, b) {
            (None, None) => return saw_crlf_diff,
            (Some((byte_a, crlf_a)), Some((byte_b, crlf_b))) => {
                if byte_a != byte_b {
                    return false;
                }
                if crlf_a != crlf_b {
                    saw_crlf_diff = true;
                }
            }
            _ => return false,
        }
    }
}

struct CrlfStream<'a> {
    reader: FileReader<'a>,
    buf: [u8; BINARY_SNIFF_LEN],
    pos: usize,
    len: usize,
    eof: bool,
    sniffed: usize,
}

impl<'a> CrlfStream<'a> {
    fn new(reader: FileReader<'a>) -> Self {
        Self {
            reader,
            buf: [0u8; BINARY_SNIFF_LEN],
            pos: 0,
            len: 0,
            eof: false,
            sniffed: 0,
        }
    }

    /// Ensures at least `min` unread bytes are buffered (unless EOF is reached).
    /// Returns `Err(())` on read error or when a NUL byte is found within the
    /// leading [`BINARY_SNIFF_LEN`] bytes.
    fn ensure_bytes(&mut self, min: usize) -> Result<(), ()> {
        while self.len.saturating_sub(self.pos) < min && !self.eof {
            let unread = self.len.saturating_sub(self.pos);
            if unread > 0 && self.pos > 0 {
                self.buf.copy_within(self.pos..self.len, 0);
            }
            self.pos = 0;
            self.len = unread;
            let Some(dst) = self.buf.get_mut(self.len..) else {
                return Ok(());
            };
            if dst.is_empty() {
                return Ok(());
            }
            let n = self.reader.read(dst).map_err(|_| ())?;
            if n == 0 {
                self.eof = true;
                break;
            }
            let new_end = self.len.saturating_add(n);
            if self.sniffed < BINARY_SNIFF_LEN {
                let sniff_take = BINARY_SNIFF_LEN.saturating_sub(self.sniffed).min(n);
                let sniff_end = self.len.saturating_add(sniff_take);
                if let Some(slice) = self.buf.get(self.len..sniff_end) {
                    if is_binary_content(slice) {
                        return Err(());
                    }
                }
                self.sniffed = self.sniffed.saturating_add(sniff_take);
            }
            self.len = new_end;
        }
        Ok(())
    }

    /// Returns the next normalized byte and whether it originated from `\r\n`.
    fn next_normalized(&mut self) -> Result<Option<(u8, bool)>, ()> {
        self.ensure_bytes(1)?;
        let Some(&byte) = self.buf.get(self.pos) else {
            return Ok(None);
        };
        if self.pos >= self.len {
            return Ok(None);
        }
        if byte == b'\r' {
            self.ensure_bytes(2)?;
            let next_pos = self.pos.saturating_add(1);
            if next_pos < self.len && self.buf.get(next_pos) == Some(&b'\n') {
                self.pos = self.pos.saturating_add(2);
                return Ok(Some((b'\n', true)));
            }
        }
        self.pos = self.pos.saturating_add(1);
        Ok(Some((byte, false)))
    }
}

/// Whether Git's clean conversion makes the before and after blobs equal.
/// `None` means Git itself would have to run a filter, so no such claim is made.
fn clean_removes_difference(
    attrs: &Attributes,
    config: &GitConfig,
    path: &[u8],
    before: &[u8],
    after: &[u8],
) -> Option<bool> {
    let path_attrs = attrs.for_path(path).ok()?;
    let Cleaned::Bytes(before_clean) =
        convert::clean(&path_attrs, config, before, Some(&[])).ok()?
    else {
        return None;
    };
    let parent = convert::needs_parent(&path_attrs, config, after).then_some(before);
    let Cleaned::Bytes(after_clean) = convert::clean(&path_attrs, config, after, parent).ok()?
    else {
        return None;
    };
    Some(before_clean == after_clean)
}
