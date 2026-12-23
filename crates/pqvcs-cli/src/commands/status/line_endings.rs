//! Bounded, streaming line-ending-only detection for `ord status`.

use std::io::{self, Read};

use pqvcs_kernel::chunk::{open_file, read_file};
use pqvcs_kernel::history::EntryKind;

use super::{crlf, LazyStatusAttributes, LineEndings};
use crate::commands::file_search::{is_binary_content, BINARY_SNIFF_LEN};
use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::config::GitConfig;
use crate::git::convert::{self, Cleaned};
use crate::repo::Repo;
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

/// Maximum file size (in bytes) inspected for line-ending-only status hints
/// (2 MiB, large enough for multi-chunk text files just over `CHUNK_THRESHOLD`
/// while bounding `clean_removes_difference` reads on huge blobs).
pub(super) const MAX_LINE_ENDINGS_BYTES: u64 = 2 * 1024 * 1024;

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
    let before_len = before_reader.total_length();
    let after_len = after_reader.total_length();
    if before_len > MAX_LINE_ENDINGS_BYTES
        || after_len > MAX_LINE_ENDINGS_BYTES
        || !crlf::lengths_compatible(before_len, after_len)
    {
        return Ok(LineEndings::No);
    }
    let only_crlf = crlf::readers_differ_only_in_crlf(
        BinarySniffReader::new(before_reader),
        BinarySniffReader::new(after_reader),
    )
    .unwrap_or(false);
    if !only_crlf {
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

/// Wrapper around a [`Read`] stream that sniffs the leading [`BINARY_SNIFF_LEN`]
/// bytes for NUL bytes and aborts immediately on binary content without reading
/// remaining chunks.
struct BinarySniffReader<R> {
    inner: R,
    sniffed: usize,
}

impl<R> BinarySniffReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, sniffed: 0 }
    }
}

impl<R: Read> Read for BinarySniffReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 && self.sniffed < BINARY_SNIFF_LEN {
            let take = BINARY_SNIFF_LEN.saturating_sub(self.sniffed).min(n);
            if let Some(slice) = buf.get(..take) {
                if is_binary_content(slice) {
                    return Err(io::Error::other("binary content"));
                }
            }
            self.sniffed = self.sniffed.saturating_add(take);
        }
        Ok(n)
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
