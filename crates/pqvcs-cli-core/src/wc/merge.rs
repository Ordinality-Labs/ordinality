//! Pure-Rust deterministic line-level 3-way text merge (diff3).
//!
//! Merges `(current, base, other)` for UTF-8 text files with no NUL in the first 8000 bytes (as Git):
//! - Non-overlapping hunks and identical edits on both sides merge cleanly.
//! - Overlapping edits emit diff3 conflict markers (`CURRENT_MARKER`,
//!   `BASE_MARKER`, `OTHER_MARKER`, `END_MARKER`) only around conflicting hunks,
//!   leaving shared context lines outside markers.

use std::ops::Range;

use pqvcs_kernel::chunk::open_file_from_encoded;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::wc::conflict::{
    detect_line_ending_bytes, LineEnding, MarkerSet, BASE_MARKER, CURRENT_MARKER, END_MARKER,
    MERGE_MARKERS, REBASE_MARKERS, UNDO_RUN_MARKERS,
};
use crate::wc::myers::collect_matches;

/// Result of a 3-way text merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// All hunks merged without overlapping conflicts.
    Clean(Vec<u8>),
    /// One or more hunks conflicted; `bytes` contain diff3 conflict markers
    /// only around the conflicting hunks, and `hunks` is the number of
    /// conflicting hunks emitted.
    Conflict {
        /// Merged bytes with diff3 conflict markers around conflicting hunks.
        bytes: Vec<u8>,
        /// Number of conflicting hunks emitted.
        hunks: usize,
    },
}

impl MergeOutcome {
    /// Returns the merged or conflict-marked bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Clean(bytes) | Self::Conflict { bytes, .. } => bytes,
        }
    }

    /// Returns `true` when the merge completed with zero conflicting hunks.
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Clean(_))
    }

    /// Returns the number of conflicting hunks (`0` for a clean merge).
    pub fn conflict_hunk_count(&self) -> usize {
        match self {
            Self::Clean(_) => 0,
            Self::Conflict { hunks, .. } => *hunks,
        }
    }
}

/// Number of leading bytes sniffed before loading full file contents for a
/// 3-way text merge.
pub const MERGE_BINARY_SNIFF_LEN: usize = 8_192;

/// Number of leading bytes searched for a NUL, matching Git's `buffer_is_binary`.
pub const BINARY_DETECTION_WINDOW: usize = 8000;

/// Returns `true` when `bytes` has a NUL (`0x00`) byte in its first
/// [`BINARY_DETECTION_WINDOW`] bytes, the same rule Git uses.
pub fn looks_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(BINARY_DETECTION_WINDOW).any(|&b| b == 0)
}

/// Returns `true` when `bytes` is valid UTF-8 and not [`looks_binary`].
pub fn is_utf8_text(bytes: &[u8]) -> bool {
    !looks_binary(bytes) && std::str::from_utf8(bytes).is_ok()
}

/// Returns `true` when a leading `prefix` of a file can still be valid UTF-8
/// text without NUL bytes. When `truncated` is `true` (the file may have more
/// bytes beyond `prefix`), an incomplete trailing multi-byte UTF-8 sequence is
/// allowed so valid UTF-8 files straddling the prefix boundary are not falsely
/// classified as binary.
pub fn is_utf8_text_prefix(prefix: &[u8], truncated: bool) -> bool {
    if looks_binary(prefix) {
        return false;
    }
    match std::str::from_utf8(prefix) {
        Ok(_) => true,
        Err(err) => truncated && err.error_len().is_none(),
    }
}

/// Loads three file objects (`ids`) as UTF-8 text in a single batched
/// object-store pass, sniffing the leading [`MERGE_BINARY_SNIFF_LEN`] bytes of
/// each file before draining any remaining chunks.
///
/// Duplicate [`ObjectId`] values in `ids` are deduplicated before calling
/// [`ObjectStore::get_batch`] so each distinct root object (and any manifest
/// chunks) is fetched at most once. Returns `Ok(None)` as soon as any file
/// fails UTF-8 / binary text checks.
pub fn load_text_merge_inputs(
    store: &dyn ObjectStore,
    ids: [&ObjectId; 3],
) -> Result<Option<[Vec<u8>; 3]>, KernelError> {
    let mut unique_ids: Vec<&ObjectId> = Vec::with_capacity(3);
    let mut slot_to_unique = [0usize; 3];
    let mut remaining_uses = [0usize; 3];
    for (slot, id) in ids.into_iter().enumerate() {
        let unique_idx = if let Some(pos) = unique_ids.iter().position(|&existing| existing == id) {
            pos
        } else {
            let pos = unique_ids.len();
            unique_ids.push(id);
            pos
        };
        if let Some(target) = slot_to_unique.get_mut(slot) {
            *target = unique_idx;
        }
        if let Some(count) = remaining_uses.get_mut(unique_idx) {
            *count = count.saturating_add(1);
        }
    }

    let encoded_batch = store.get_batch(&unique_ids)?;
    if encoded_batch.len() != unique_ids.len() {
        let missing = unique_ids.first().copied().unwrap_or(ids[0]).clone();
        return Err(KernelError::Integrity(missing));
    }

    let mut readers = Vec::with_capacity(unique_ids.len());
    for (&id, encoded) in unique_ids.iter().zip(encoded_batch) {
        readers.push(open_file_from_encoded(store, id, encoded)?);
    }

    let mut buffers = Vec::with_capacity(readers.len());
    for reader in &mut readers {
        let prefix = reader.read_prefix(MERGE_BINARY_SNIFF_LEN)?;
        let truncated = u64::try_from(prefix.len()).is_ok_and(|n| n < reader.total_length());
        if !is_utf8_text_prefix(&prefix, truncated) {
            return Ok(None);
        }
        buffers.push(prefix);
    }

    for (reader, buf) in readers.iter_mut().zip(&mut buffers) {
        reader.read_remaining_into(buf)?;
        if !is_utf8_text(buf) {
            return Ok(None);
        }
    }

    let mut take_slot = |slot: usize| -> Vec<u8> {
        let unique_idx = slot_to_unique.get(slot).copied().unwrap_or(0);
        let Some(buf) = buffers.get_mut(unique_idx) else {
            return Vec::new();
        };
        let Some(uses) = remaining_uses.get_mut(unique_idx) else {
            return buf.clone();
        };
        *uses = uses.saturating_sub(1);
        if *uses == 0 {
            std::mem::take(buf)
        } else {
            buf.clone()
        }
    };

    let first = take_slot(0);
    let second = take_slot(1);
    let third = take_slot(2);
    Ok(Some([first, second, third]))
}

/// Returns `true` when `bytes` appears to contain unresolved diff3 / conflict
/// markers (either `ord` markers or standard 7-character `<<<<<<<` / `>>>>>>>`
/// conflict lines).
pub fn contains_conflict_markers(bytes: &[u8]) -> bool {
    let current_trimmed = strip_line_ending(CURRENT_MARKER);
    let base_trimmed = strip_line_ending(BASE_MARKER);
    let end_trimmed = strip_line_ending(END_MARKER);
    let merge_base_trimmed = strip_line_ending(MERGE_MARKERS.base);
    let rebase_base_trimmed = strip_line_ending(REBASE_MARKERS.base);

    for line in split_lines(bytes) {
        let trimmed = strip_line_ending(line);
        if trimmed == current_trimmed
            || trimmed == base_trimmed
            || trimmed == end_trimmed
            || trimmed == merge_base_trimmed
            || trimmed == rebase_base_trimmed
            || trimmed == b"<<<<<<<"
            || trimmed.starts_with(b"<<<<<<< ")
            || trimmed == b">>>>>>>"
            || trimmed.starts_with(b">>>>>>> ")
        {
            return true;
        }
    }
    false
}

fn strip_line_ending(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Splits `bytes` into line slices, keeping each line's trailing `\n` (or
/// `\r\n`) attached so concatenating the returned slices reproduces `bytes`
/// verbatim.
pub fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            let end = idx.saturating_add(1);
            if let Some(slice) = bytes.get(start..end) {
                lines.push(slice);
            }
            start = end;
        }
    }
    if start < bytes.len()
        && let Some(slice) = bytes.get(start..)
    {
        lines.push(slice);
    }
    lines
}

/// A contiguous edit hunk mapping `base[base_range]` to `side[side_range]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffHunk {
    base: Range<usize>,
    side: Range<usize>,
}

/// Performs a deterministic line-level 3-way merge of `current` and `other`
/// against their common `base`, using undo-run conflict marker labels.
///
/// For `ord undo --run`, `base` is the after-run state, `current` is the
/// working-copy state, and `other` is the before-run state.
pub fn merge_text(current: &[u8], base: &[u8], other: &[u8]) -> MergeOutcome {
    merge_text_with_markers(current, base, other, UNDO_RUN_MARKERS)
}

/// Performs a deterministic line-level 3-way merge of `current` and `other`
/// against their common `base`, emitting conflict hunks with `markers`.
pub fn merge_text_with_markers(
    current: &[u8],
    base: &[u8],
    other: &[u8],
    markers: MarkerSet,
) -> MergeOutcome {
    if current == other {
        return MergeOutcome::Clean(current.to_vec());
    }
    if current == base {
        return MergeOutcome::Clean(other.to_vec());
    }
    if other == base {
        return MergeOutcome::Clean(current.to_vec());
    }

    let line_ending = detect_line_ending_bytes(Some(current), [current, base, other]);

    let base_lines = split_lines(base);
    let current_lines = split_lines(current);
    let other_lines = split_lines(other);

    let current_hunks = diff_hunks(&base_lines, &current_lines);
    let other_hunks = diff_hunks(&base_lines, &other_lines);

    let mut out = Vec::with_capacity(
        current
            .len()
            .max(base.len())
            .max(other.len())
            .saturating_add(128),
    );
    let mut conflict_hunks = 0usize;

    let mut b_pos = 0usize;
    let mut c_pos = 0usize;
    let mut o_pos = 0usize;
    let mut ci = 0usize;
    let mut oi = 0usize;

    loop {
        let next_c = current_hunks.get(ci);
        let next_o = other_hunks.get(oi);

        let next_start = match (next_c, next_o) {
            (None, None) => break,
            (Some(c), None) => c.base.start,
            (None, Some(o)) => o.base.start,
            (Some(c), Some(o)) => c.base.start.min(o.base.start),
        };

        // Emit unchanged base lines before the next hunk cluster.
        if next_start > b_pos {
            let count = next_start.saturating_sub(b_pos);
            append_lines(&mut out, slice_range(&base_lines, b_pos..next_start));
            b_pos = next_start;
            c_pos = c_pos.saturating_add(count);
            o_pos = o_pos.saturating_add(count);
        }

        // Gather the maximal overlapping cluster of hunks from both sides.
        let mut cluster_base = next_start..next_start;
        let mut cluster_has_c = false;
        let mut cluster_has_o = false;
        let mut seeded = false;

        // Seed the cluster with whichever hunk starts at `next_start` (preferring
        // an empty insertion if one starts here, or whichever starts first).
        if let Some(c) = current_hunks.get(ci)
            && c.base.start == next_start
        {
            cluster_base = c.base.clone();
            cluster_has_c = true;
            seeded = true;
            ci = ci.saturating_add(1);
        }
        if !seeded
            && let Some(o) = other_hunks.get(oi)
            && o.base.start == next_start
        {
            cluster_base = o.base.clone();
            cluster_has_o = true;
            oi = oi.saturating_add(1);
        }

        // Expand cluster while the next hunk on either side overlaps `cluster_base`.
        loop {
            let mut extended = false;
            if let Some(c) = current_hunks.get(ci)
                && ranges_overlap(&cluster_base, &c.base)
            {
                cluster_base.start = cluster_base.start.min(c.base.start);
                cluster_base.end = cluster_base.end.max(c.base.end);
                cluster_has_c = true;
                ci = ci.saturating_add(1);
                extended = true;
            }
            if let Some(o) = other_hunks.get(oi)
                && ranges_overlap(&cluster_base, &o.base)
            {
                cluster_base.start = cluster_base.start.min(o.base.start);
                cluster_base.end = cluster_base.end.max(o.base.end);
                cluster_has_o = true;
                oi = oi.saturating_add(1);
                extended = true;
            }
            if !extended {
                break;
            }
        }

        // Compute the corresponding end positions in `current_lines` and `other_lines`.
        let c_end = side_end_for_base(&current_hunks, ci, b_pos, c_pos, cluster_base.end);
        let o_end = side_end_for_base(&other_hunks, oi, b_pos, o_pos, cluster_base.end);

        let b_slice = slice_range(&base_lines, cluster_base.clone());
        let c_slice = slice_range(&current_lines, c_pos..c_end);
        let o_slice = slice_range(&other_lines, o_pos..o_end);

        if !cluster_has_o {
            append_lines(&mut out, c_slice);
        } else if !cluster_has_c {
            append_lines(&mut out, o_slice);
        } else if c_slice == o_slice {
            append_lines(&mut out, c_slice);
        } else if c_slice == b_slice {
            append_lines(&mut out, o_slice);
        } else if o_slice == b_slice {
            append_lines(&mut out, c_slice);
        } else {
            conflict_hunks = conflict_hunks.saturating_add(1);
            emit_conflict_hunk(&mut out, c_slice, b_slice, o_slice, markers, line_ending);
        }

        b_pos = cluster_base.end;
        c_pos = c_end;
        o_pos = o_end;
    }

    // Emit any remaining trailing unchanged base lines.
    if b_pos < base_lines.len() {
        append_lines(&mut out, slice_range(&base_lines, b_pos..base_lines.len()));
    }

    if conflict_hunks > 0 {
        MergeOutcome::Conflict {
            bytes: out,
            hunks: conflict_hunks,
        }
    } else {
        MergeOutcome::Clean(out)
    }
}

/// Maps `cluster_base_end` to the corresponding end index in a side's line
/// array given the hunks consumed up to index `consumed_count`.
fn side_end_for_base(
    hunks: &[DiffHunk],
    consumed_count: usize,
    b_pos: usize,
    side_pos: usize,
    cluster_base_end: usize,
) -> usize {
    if consumed_count > 0
        && let Some(last) = hunks.get(consumed_count.saturating_sub(1))
        && last.base.end >= b_pos
    {
        let trailing_unchanged = cluster_base_end.saturating_sub(last.base.end);
        return last.side.end.saturating_add(trailing_unchanged);
    }
    let unchanged = cluster_base_end.saturating_sub(b_pos);
    side_pos.saturating_add(unchanged)
}

/// Returns `true` when two base ranges overlap or when a pure insertion touches
/// the boundary of another hunk.
fn ranges_overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    if a.start < a.end && b.start < b.end {
        a.start < b.end && b.start < a.end
    } else {
        a.start <= b.end && b.start <= a.end
    }
}

fn slice_range<'a>(lines: &'a [&'a [u8]], range: Range<usize>) -> &'a [&'a [u8]] {
    lines.get(range).unwrap_or(&[])
}

fn append_lines(out: &mut Vec<u8>, lines: &[&[u8]]) {
    for line in lines {
        out.extend_from_slice(line);
    }
}

fn emit_conflict_hunk(
    out: &mut Vec<u8>,
    current: &[&[u8]],
    base: &[&[u8]],
    other: &[&[u8]],
    markers: MarkerSet,
    line_ending: LineEnding,
) {
    let eol = line_ending.as_bytes();
    for (marker, lines) in [
        (markers.current, current),
        (markers.base, base),
        (markers.other, other),
    ] {
        out.extend_from_slice(marker);
        out.extend_from_slice(eol);
        append_lines(out, lines);
        if let Some(last) = lines.last()
            && !last.is_empty()
            && !last.ends_with(b"\n")
        {
            out.extend_from_slice(eol);
        }
    }
    out.extend_from_slice(markers.end);
    out.extend_from_slice(eol);
}

/// Computes sorted, disjoint edit hunks transforming `base` into `side`.
fn diff_hunks(base: &[&[u8]], side: &[&[u8]]) -> Vec<DiffHunk> {
    let mut matches = Vec::new();
    collect_matches(base, 0, base.len(), side, 0, side.len(), &mut matches);

    let mut hunks = Vec::new();
    let mut b_cur = 0usize;
    let mut s_cur = 0usize;

    for (b_match, s_match, len) in matches {
        if b_cur < b_match || s_cur < s_match {
            hunks.push(DiffHunk {
                base: b_cur..b_match,
                side: s_cur..s_match,
            });
        }
        b_cur = b_match.saturating_add(len);
        s_cur = s_match.saturating_add(len);
    }
    if b_cur < base.len() || s_cur < side.len() {
        hunks.push(DiffHunk {
            base: b_cur..base.len(),
            side: s_cur..side.len(),
        });
    }
    hunks
}

#[cfg(test)]
mod tests {
    use super::{is_utf8_text, is_utf8_text_prefix, merge_text, MergeOutcome};

    #[test]
    fn non_overlapping_edits_merge_cleanly() {
        let base = b"line 1\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n";
        let current = b"line 1 (user)\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n";
        let other = b"line 1\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n";

        let got = merge_text(current, base, other);
        assert_eq!(
            got,
            MergeOutcome::Clean(
                b"line 1 (user)\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n".to_vec()
            )
        );
    }

    #[test]
    fn identical_edits_on_both_sides_merge_cleanly() {
        let base = b"a\nb\nc\n";
        let current = b"a\nB\nc\n";
        let other = b"a\nB\nc\n";

        assert_eq!(
            merge_text(current, base, other),
            MergeOutcome::Clean(b"a\nB\nc\n".to_vec())
        );
    }

    #[test]
    fn overlapping_edit_emits_hunk_markers_only_around_conflict() {
        let base = b"line 1\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n";
        let current = b"line 1\nline 2\nline 3\nline 4\nline 5 (user)\nline 6\n";
        let other = b"line 1\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n";

        let got = merge_text(current, base, other);
        let want = b"line 1\nline 2\nline 3\nline 4\n\
<<<<<<< current\n\
line 5 (user)\n\
||||||| after agent run\n\
line 5 (agent)\n\
=======\n\
line 5 (before)\n\
>>>>>>> before agent run\n\
line 6\n";
        assert_eq!(
            got,
            MergeOutcome::Conflict {
                bytes: want.to_vec(),
                hunks: 1,
            }
        );
        assert_eq!(got.conflict_hunk_count(), 1);
    }

    #[test]
    fn multiple_disjoint_conflicts_report_accurate_hunk_count() {
        let base = b"a\nb1\nc\nd\ne1\nf\n";
        let current = b"a\nb_cur\nc\nd\ne_cur\nf\n";
        let other = b"a\nb_oth\nc\nd\ne_oth\nf\n";

        let got = merge_text(current, base, other);
        assert_eq!(got.conflict_hunk_count(), 2);
        assert!(matches!(got, MergeOutcome::Conflict { hunks: 2, .. }));
    }

    #[test]
    fn mixed_clean_and_conflicting_hunks_auto_merge_clean_parts() {
        let base = b"h1\nc1\nc2\nmid_base\nc3\nc4\ntail_agent\n";
        let current = b"h1_user\nc1\nc2\nmid_user\nc3\nc4\ntail_agent\n";
        let other = b"h1\nc1\nc2\nmid_before\nc3\nc4\ntail_before\n";

        let got = merge_text(current, base, other);
        let want = b"h1_user\nc1\nc2\n\
<<<<<<< current\n\
mid_user\n\
||||||| after agent run\n\
mid_base\n\
=======\n\
mid_before\n\
>>>>>>> before agent run\n\
c3\nc4\ntail_before\n";
        assert_eq!(
            got,
            MergeOutcome::Conflict {
                bytes: want.to_vec(),
                hunks: 1,
            }
        );
    }

    #[test]
    fn insertions_and_deletions_at_distinct_positions_merge_cleanly() {
        let base = b"a\nb\nc\nd\n";
        let current = b"header\na\nb\nc\nd\n";
        let other = b"a\nb\nd\nfooter\n";

        assert_eq!(
            merge_text(current, base, other),
            MergeOutcome::Clean(b"header\na\nb\nd\nfooter\n".to_vec())
        );
    }

    #[test]
    fn conflicting_insertions_at_same_point_emit_conflict() {
        let base = b"a\nb\n";
        let current = b"a\nfrom_current\nb\n";
        let other = b"a\nfrom_other\nb\n";

        let got = merge_text(current, base, other);
        let want = b"a\n\
<<<<<<< current\n\
from_current\n\
||||||| after agent run\n\
=======\n\
from_other\n\
>>>>>>> before agent run\n\
b\n";
        assert_eq!(
            got,
            MergeOutcome::Conflict {
                bytes: want.to_vec(),
                hunks: 1,
            }
        );
    }

    #[test]
    fn crlf_and_missing_trailing_newline_are_preserved() {
        let base = b"one\r\ntwo\r\nthree";
        let current = b"ONE\r\ntwo\r\nthree";
        let other = b"one\r\ntwo\r\nTHREE";

        assert_eq!(
            merge_text(current, base, other),
            MergeOutcome::Clean(b"ONE\r\ntwo\r\nTHREE".to_vec())
        );
    }

    #[test]
    fn merge_is_deterministic() {
        let base = b"1\n2\n3\n4\n5\n";
        let current = b"1\n2c\n3\n4c\n5\n";
        let other = b"1\n2o\n3\n4\n5o\n";
        let first = merge_text(current, base, other);
        for _ in 0..10 {
            assert_eq!(merge_text(current, base, other), first);
        }
    }

    #[test]
    fn contains_conflict_markers_detects_markers_without_markdown_false_positive() {
        assert!(super::contains_conflict_markers(
            b"ok\n<<<<<<< current\na\n||||||| after agent run\nb\n=======\nc\n>>>>>>> before agent run\n"
        ));
        assert!(super::contains_conflict_markers(
            b"<<<<<<< HEAD\na\n=======\nb\n>>>>>>> branch\n"
        ));
        assert!(!super::contains_conflict_markers(
            b"Heading\n=======\nNormal text\n"
        ));
        assert!(!super::contains_conflict_markers(b"clean file\n"));
    }

    #[test]
    fn is_utf8_text_rejects_nul_and_invalid_utf8() {
        assert!(is_utf8_text(b"hello\nworld\n"));
        assert!(is_utf8_text(b""));
        assert!(!is_utf8_text(b"a\0b"));
        assert!(!is_utf8_text(b"\xff\xfe"));
    }

    #[test]
    fn is_utf8_text_prefix_handles_boundary_multibyte_and_binary() {
        assert!(is_utf8_text_prefix(b"hello\n", false));
        assert!(!is_utf8_text_prefix(b"a\0b", true));
        assert!(!is_utf8_text_prefix(b"\xff\xfe", true));

        // Incomplete trailing 4-byte UTF-8 char (first 2 bytes of U+1F600):
        // allowed when truncated, rejected at EOF.
        let truncated_char = b"hello\xf0\x9f";
        assert!(is_utf8_text_prefix(truncated_char, true));
        assert!(!is_utf8_text_prefix(truncated_char, false));
    }

    #[test]
    fn nul_past_detection_window_is_text_and_inside_is_binary() {
        let mut late = vec![b'a'; super::BINARY_DETECTION_WINDOW];
        late.push(0);
        assert!(!super::looks_binary(&late));
        assert!(is_utf8_text(&late));
        assert!(is_utf8_text_prefix(&late, true));
        let mut edge = vec![b'a'; super::BINARY_DETECTION_WINDOW - 1];
        edge.push(0);
        assert!(super::looks_binary(&edge));
        assert!(!is_utf8_text(&edge));
        assert!(!is_utf8_text_prefix(&edge, true));
    }

    #[test]
    fn late_nul_files_merge_cleanly() {
        let pad = "x\n".repeat(super::BINARY_DETECTION_WINDOW);
        let base = format!("a\n{pad}b\0\nc\n");
        let ours = base.replacen("a\n", "A\n", 1);
        let theirs = base.replacen("c\n", "C\n", 1);
        let want = format!("A\n{pad}b\0\nC\n");
        let out = merge_text(ours.as_bytes(), base.as_bytes(), theirs.as_bytes());
        assert_eq!(out, MergeOutcome::Clean(want.into_bytes()));
    }
}
