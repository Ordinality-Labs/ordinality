//! Pipelined `git cat-file --batch --filters` reader and Boyer-Moore-Horspool
//! sentinel framing.

use std::ffi::{OsStr, OsString};
use std::io::{BufRead, Read, Write};
use std::path::Path;

use pqvcs_kernel::git::GitId;
use pqvcs_kernel::history::ChangeId;

use crate::git::binary::{Batch, Git};
use pqvcs_cli_core::CliError;

const FILTERED_CAT_FILE_HEADER_LIMIT: usize = 128;
const FILTERED_CAT_FILE_OBJECT_LIMIT: usize = 256 * 1024 * 1024;
/// Maximum stdin bytes written per pipelined chunk to `cat-file --batch
/// --filters` (kept well below the 4 KiB Windows / 64 KiB Unix pipe buffer
/// to prevent write-side blocking before draining stdout).
const MAX_PIPELINE_STDIN_BYTES: usize = 2048;
/// Maximum number of requests pipelined in a single flush.
const MAX_PIPELINE_REQUESTS: usize = 32;

/// A batch smudge reader backed by a single `git --no-replace-objects cat-file
/// --batch --filters` process.
///
/// Drop this reader after any stream error or `.gitattributes` change.
#[derive(Debug)]
#[doc(hidden)]
pub struct FilteredCatFile {
    batch: Batch,
}

impl FilteredCatFile {
    /// Starts a `cat-file --batch --filters` child in `work_tree` with `index`
    /// and any leading `-c` overrides in `leading_args`.
    pub(crate) fn start(
        git: &Git,
        work_tree: &Path,
        index: &Path,
        leading_args: &[OsString],
    ) -> Result<Self, CliError> {
        let mut args: Vec<OsString> = leading_args.to_vec();
        args.extend(
            ["--no-replace-objects", "cat-file", "--batch", "--filters"].map(OsString::from),
        );
        let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let batch = git.batch_in(work_tree, index, &args)?;
        Ok(Self { batch })
    }

    /// Reads the filtered (smudged) bytes for `blob` at `path`.
    ///
    /// Because `git cat-file --batch --filters` reports the raw (unfiltered)
    /// blob size in its header, each request is followed by a fresh 128-bit
    /// random sentinel request (`<sentinel>\n`) whose `<sentinel> missing\n`
    /// line frames the exact filtered payload regardless of size changes.
    pub(crate) fn read(&mut self, blob: &GitId, path: &[u8]) -> Result<Vec<u8>, CliError> {
        let hex = hex::encode(blob.bytes());
        let sentinel = format!("ord-batch-sentinel-{}", hex::encode(ChangeId::random()?.0));
        self.batch
            .write_all(hex.as_bytes())
            .and_then(|()| self.batch.write_all(b" "))
            .and_then(|()| self.batch.write_all(path))
            .and_then(|()| self.batch.write_all(b"\n"))
            .and_then(|()| self.batch.write_all(sentinel.as_bytes()))
            .and_then(|()| self.batch.write_all(b"\n"))
            .and_then(|()| self.batch.flush())
            .map_err(|_| CliError::GitData("could not send filtered cat-file request"))?;

        let header = read_filtered_header(&mut self.batch)?;
        parse_filtered_header(&header, hex.as_bytes())?;

        let marker = format!("\n{sentinel} missing\n").into_bytes();
        read_until_marker(&mut self.batch, &marker)
    }

    /// Reads multiple `(blob, path)` items using bounded windowed pipelining.
    pub(crate) fn read_batch(
        &mut self,
        items: &[(&GitId, &[u8])],
    ) -> Result<Vec<Vec<u8>>, CliError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if let &[(blob, path)] = items {
            return Ok(vec![self.read(blob, path)?]);
        }
        let prefix = hex::encode(ChangeId::random()?.0);
        let mut results = Vec::with_capacity(items.len());
        let mut start = 0usize;
        let mut pending: Vec<(String, Vec<u8>)> = Vec::with_capacity(MAX_PIPELINE_REQUESTS);

        while start < items.len() {
            pending.clear();
            let mut stdin_bytes = 0usize;
            let mut end = start;
            while end < items.len() && pending.len() < MAX_PIPELINE_REQUESTS {
                let Some(&(blob, path)) = items.get(end) else {
                    break;
                };
                let hex = hex::encode(blob.bytes());
                let sentinel = format!("ord-batch-sentinel-{prefix}-{end}");
                let req_len = hex
                    .len()
                    .saturating_add(1)
                    .saturating_add(path.len())
                    .saturating_add(1)
                    .saturating_add(sentinel.len())
                    .saturating_add(1);
                if !pending.is_empty()
                    && stdin_bytes.saturating_add(req_len) > MAX_PIPELINE_STDIN_BYTES
                {
                    break;
                }
                self.batch
                    .write_all(hex.as_bytes())
                    .and_then(|()| self.batch.write_all(b" "))
                    .and_then(|()| self.batch.write_all(path))
                    .and_then(|()| self.batch.write_all(b"\n"))
                    .and_then(|()| self.batch.write_all(sentinel.as_bytes()))
                    .and_then(|()| self.batch.write_all(b"\n"))
                    .map_err(|_| CliError::GitData("could not send filtered cat-file request"))?;
                let marker = format!("\n{sentinel} missing\n").into_bytes();
                pending.push((hex, marker));
                stdin_bytes = stdin_bytes.saturating_add(req_len);
                end = end.saturating_add(1);
            }
            self.batch
                .flush()
                .map_err(|_| CliError::GitData("could not send filtered cat-file request"))?;

            for (hex, marker) in &pending {
                let header = read_filtered_header(&mut self.batch)?;
                parse_filtered_header(&header, hex.as_bytes())?;
                let body = read_until_marker(&mut self.batch, marker)?;
                results.push(body);
            }
            start = end;
        }

        Ok(results)
    }
}

pub(super) fn read_filtered_header(input: &mut impl BufRead) -> Result<Vec<u8>, CliError> {
    let mut header = Vec::with_capacity(FILTERED_CAT_FILE_HEADER_LIMIT);
    let read = Read::take(&mut *input, FILTERED_CAT_FILE_HEADER_LIMIT as u64)
        .read_until(b'\n', &mut header)
        .map_err(|_| CliError::GitData("incomplete filtered cat-file header"))?;
    if header.last() == Some(&b'\n') {
        header.pop();
        return Ok(header);
    }
    if read == FILTERED_CAT_FILE_HEADER_LIMIT {
        return Err(CliError::GitData(
            "filtered cat-file header exceeds size limit",
        ));
    }
    Err(CliError::GitData("incomplete filtered cat-file header"))
}

pub(super) fn parse_filtered_header(header: &[u8], requested_hex: &[u8]) -> Result<(), CliError> {
    let pos = header
        .iter()
        .position(|&byte| byte == b' ')
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    let (hex, tail) = header
        .split_at_checked(pos)
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    let rest = tail
        .get(1..)
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    if hex != requested_hex {
        return Err(CliError::GitData(
            "filtered cat-file object ID did not match request",
        ));
    }
    if rest == b"missing" {
        return Err(CliError::GitData("Git object is missing"));
    }
    let ty_pos = rest
        .iter()
        .position(|&byte| byte == b' ')
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    let (ty, size_tail) = rest
        .split_at_checked(ty_pos)
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    let size = size_tail
        .get(1..)
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    if ty != b"blob" {
        return Err(CliError::GitData(
            "unexpected filtered cat-file object type",
        ));
    }
    let valid_size = !size.is_empty() && size.iter().all(u8::is_ascii_digit);
    if !valid_size {
        return Err(CliError::GitData("invalid filtered cat-file object size"));
    }
    Ok(())
}

pub(super) fn read_until_marker(
    input: &mut impl BufRead,
    marker: &[u8],
) -> Result<Vec<u8>, CliError> {
    let max_bytes = FILTERED_CAT_FILE_OBJECT_LIMIT.saturating_add(marker.len());
    let searcher = MarkerSearcher::new(marker);
    let mut out = Vec::new();
    loop {
        let available = input
            .fill_buf()
            .map_err(|_| CliError::GitData("could not read filtered cat-file body"))?;
        if available.is_empty() {
            return Err(CliError::GitData(
                "filtered cat-file stream terminated unexpectedly",
            ));
        }
        let prev_len = out.len();
        let remaining = max_bytes.saturating_sub(prev_len);
        let take = available.len().min(remaining);
        let chunk = available
            .get(..take)
            .ok_or(CliError::GitData("could not read filtered cat-file body"))?;
        out.extend_from_slice(chunk);
        let search_start = prev_len.saturating_sub(marker.len().saturating_sub(1));
        if let Some(rel_pos) = out.get(search_start..).and_then(|tail| searcher.find(tail)) {
            let match_start = search_start.saturating_add(rel_pos);
            let match_end = match_start.saturating_add(marker.len());
            let consumed = match_end.saturating_sub(prev_len);
            input.consume(consumed);
            out.truncate(match_start);
            return Ok(out);
        }
        input.consume(take);
        if out.len() >= max_bytes {
            return Err(CliError::GitData(
                "filtered cat-file object exceeds size limit",
            ));
        }
    }
}

/// Boyer-Moore-Horspool substring searcher with a precomputed bad-character
/// shift table, avoiding O(N*M) sliding-window comparisons for long sentinels.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct MarkerSearcher<'a> {
    needle: &'a [u8],
    shift: [usize; 256],
}

impl<'a> MarkerSearcher<'a> {
    #[doc(hidden)]
    pub fn new(needle: &'a [u8]) -> Self {
        let len = needle.len();
        let mut shift = [len; 256];
        if let Some(prefix) = len.checked_sub(1).and_then(|last| needle.get(..last)) {
            let last = prefix.len();
            for (i, &byte) in prefix.iter().enumerate() {
                if let Some(slot) = shift.get_mut(usize::from(byte)) {
                    *slot = last.saturating_sub(i);
                }
            }
        }
        Self { needle, shift }
    }

    #[doc(hidden)]
    pub fn find(&self, haystack: &[u8]) -> Option<usize> {
        let m = self.needle.len();
        if m == 0 {
            return Some(0);
        }
        let last = m.checked_sub(1)?;
        let last_byte = *self.needle.get(last)?;
        let prefix = self.needle.get(..last)?;
        let limit = haystack.len().checked_sub(m)?;
        let mut i = 0usize;
        while i <= limit {
            let tail_pos = i.saturating_add(last);
            let tail = *haystack.get(tail_pos)?;
            if tail == last_byte && haystack.get(i..tail_pos) == Some(prefix) {
                return Some(i);
            }
            let step = self
                .shift
                .get(usize::from(tail))
                .copied()
                .unwrap_or(1)
                .max(1);
            i = i.saturating_add(step);
        }
        None
    }
}

/// Whether `path` can be framed on a single line of `cat-file --batch --filters`
/// (`<blob_hex> <path>\n`) without ambiguity.
pub(super) fn batch_smudge_path_is_safe(path: &[u8]) -> bool {
    !path.is_empty()
        && !path.contains(&b'\n')
        && !path.contains(&b'\r')
        && !path.contains(&0)
        && !matches!(path.first(), Some(b' ' | b'\t'))
}
