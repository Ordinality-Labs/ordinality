//! Exact zero-fuzz hunk application and 3-way base/target synthesis for
//! `ord apply`.
//!
//! - Exact mode requires every context and deleted line (including trailing
//!   newline presence) to match verbatim. It never guesses fuzz factors.
//! - When `--3way` is enabled and a hunk fails exact matching, [`synthesize_three_way`]
//!   reconstructs `(base_bytes, theirs_bytes)` from the current file and the
//!   patch hunks so `merge_trees` / `merge_text` can cleanly merge
//!   non-overlapping edits and record overlapping/drifted hunks as first-class
//!   `EntryKind::Conflict` entries.

use crate::wc::merge::split_lines;

use super::parser::{Hunk, HunkLineKind};

/// Failure details when a hunk cannot match cleanly in exact mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HunkFailure {
    /// 1-based hunk index within the file patch.
    pub hunk_index: usize,
    /// Raw `@@ ... @@` hunk header for diagnostics.
    pub header: String,
    /// Human-readable reason.
    pub reason: String,
}

/// Direction of a line-ending-only mismatch between a patch and the working copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEndingMismatch {
    /// The patch uses CRLF (`\r\n`) while the working copy uses LF (`\n`).
    PatchCrlfWorkingCopyLf,
    /// The patch uses LF (`\n`) while the working copy uses CRLF (`\r\n`).
    PatchLfWorkingCopyCrlf,
    /// Both CRLF and LF differences appear between the patch and working copy.
    Mixed,
}

impl LineEndingMismatch {
    /// Returns an actionable user-facing diagnostic message describing the
    /// line-ending mismatch direction and recovery options.
    pub fn diagnostic_message(self) -> &'static str {
        match self {
            Self::PatchCrlfWorkingCopyLf => {
                "line endings differ (patch uses CRLF while working copy uses LF); normalize line endings or retry with --3way"
            }
            Self::PatchLfWorkingCopyCrlf => {
                "line endings differ (patch uses LF while working copy uses CRLF); normalize line endings or retry with --3way"
            }
            Self::Mixed => {
                "line endings differ (mixed CRLF and LF between patch and working copy); normalize line endings or retry with --3way"
            }
        }
    }
}

/// Applies all `hunks` to `original` using strict zero-fuzz matching.
///
/// Each hunk's expected old lines (context + delete) must match verbatim,
/// including trailing newline presence. If the hunk does not match at its
/// nominal line offset, an exact verbatim match is searched outward from the
/// nominal position without dropping any context lines.
pub fn apply_hunks_exact(original: &[u8], hunks: &[Hunk]) -> Result<Vec<u8>, HunkFailure> {
    let orig_lines = split_lines(original);
    let mut output: Vec<Vec<u8>> = Vec::with_capacity(orig_lines.len());
    let mut cursor = 0usize;
    let mut line_delta: isize = 0;

    for (idx, hunk) in hunks.iter().enumerate() {
        let old_expected = hunk_old_lines(hunk);
        let nominal = nominal_index(hunk.old_start, hunk.old_count, line_delta, orig_lines.len());

        let match_pos =
            find_exact_match(&orig_lines, &old_expected, cursor, nominal).ok_or_else(|| {
                HunkFailure {
                    hunk_index: idx.saturating_add(1),
                    header: hunk.header.clone(),
                    reason: "context or deleted lines do not match working copy".to_owned(),
                }
            })?;

        // Copy unchanged lines from `cursor..match_pos`.
        if let Some(unchanged) = orig_lines.get(cursor..match_pos) {
            for &line in unchanged {
                output.push(line.to_vec());
            }
        }

        // Emit new lines from hunk (context + add).
        for line in &hunk.lines {
            match line.kind {
                HunkLineKind::Context | HunkLineKind::Add => {
                    output.push(line.to_bytes());
                }
                HunkLineKind::Delete => {}
            }
        }

        cursor = match_pos.saturating_add(old_expected.len());
        let old_len_i = isize::try_from(hunk.old_count).unwrap_or(isize::MAX);
        let new_len_i = isize::try_from(hunk.new_count).unwrap_or(isize::MAX);
        line_delta = line_delta
            .saturating_add(new_len_i)
            .saturating_sub(old_len_i);
    }

    // Copy remaining tail lines.
    if let Some(tail) = orig_lines.get(cursor..) {
        for &line in tail {
            output.push(line.to_vec());
        }
    }

    Ok(join_lines(&output))
}

/// Checks whether the first hunk that fails exact matching in `hunks` would
/// match `original` after normalizing CRLF (`\r\n`) and LF (`\n`) line endings.
///
/// Returns `Some(LineEndingMismatch)` only when normalizing line endings yields
/// an exact match for that failing hunk and at least one line differs in CRLF
/// vs LF. Trailing newline presence (`\n` vs no `\n`) is preserved strictly.
pub fn diagnose_hunk_line_ending_mismatch(
    original: &[u8],
    hunks: &[Hunk],
) -> Option<LineEndingMismatch> {
    let orig_lines = split_lines(original);
    let mut cursor = 0usize;
    let mut line_delta: isize = 0;

    for hunk in hunks {
        let old_expected = hunk_old_lines(hunk);
        let nominal = nominal_index(hunk.old_start, hunk.old_count, line_delta, orig_lines.len());

        if let Some(match_pos) = find_exact_match(&orig_lines, &old_expected, cursor, nominal) {
            cursor = match_pos.saturating_add(old_expected.len());
            let old_len_i = isize::try_from(hunk.old_count).unwrap_or(isize::MAX);
            let new_len_i = isize::try_from(hunk.new_count).unwrap_or(isize::MAX);
            line_delta = line_delta
                .saturating_add(new_len_i)
                .saturating_sub(old_len_i);
            continue;
        }

        let norm_pos = find_normalized_match(&orig_lines, &old_expected, cursor, nominal)?;
        let end = norm_pos.saturating_add(old_expected.len());
        let actual_slice = orig_lines.get(norm_pos..end)?;
        return classify_line_ending_mismatch(actual_slice, &old_expected);
    }

    None
}

/// Checks whether `working_copy` and `expected` differ only by CRLF (`\r\n`)
/// versus LF (`\n`) line endings.
///
/// Used for delete-patch content verification when exact byte equality fails.
pub fn diagnose_bytes_line_ending_mismatch(
    working_copy: &[u8],
    expected: &[u8],
) -> Option<LineEndingMismatch> {
    if working_copy == expected {
        return None;
    }
    let actual_lines = split_lines(working_copy);
    let expected_lines = split_lines(expected);
    classify_line_ending_mismatch(&actual_lines, &expected_lines)
}

/// Applies creation hunks (from `/dev/null`) to produce new file bytes.
pub fn materialize_created_file(hunks: &[Hunk]) -> Result<Vec<u8>, HunkFailure> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for (idx, hunk) in hunks.iter().enumerate() {
        for line in &hunk.lines {
            match line.kind {
                HunkLineKind::Add => out.push(line.to_bytes()),
                HunkLineKind::Context | HunkLineKind::Delete => {
                    return Err(HunkFailure {
                        hunk_index: idx.saturating_add(1),
                        header: hunk.header.clone(),
                        reason: "file creation patch contains context or delete lines".to_owned(),
                    });
                }
            }
        }
    }
    Ok(join_lines(&out))
}

/// Extracts the expected old file bytes from a deletion patch.
pub fn expected_deleted_file(hunks: &[Hunk]) -> Result<Vec<u8>, HunkFailure> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for (idx, hunk) in hunks.iter().enumerate() {
        for line in &hunk.lines {
            match line.kind {
                HunkLineKind::Delete => out.push(line.to_bytes()),
                HunkLineKind::Context | HunkLineKind::Add => {
                    return Err(HunkFailure {
                        hunk_index: idx.saturating_add(1),
                        header: hunk.header.clone(),
                        reason: "file deletion patch contains context or add lines".to_owned(),
                    });
                }
            }
        }
    }
    Ok(join_lines(&out))
}

/// Synthesizes `(base_bytes, theirs_bytes)` for a 3-way merge against
/// `ours_bytes` when exact hunk matching failed.
///
/// - For hunks that match cleanly in `ours_bytes`, `base` keeps `ours`'s lines
///   and `theirs` applies the hunk's new lines, so `merge_text` merges them
///   cleanly.
/// - For hunks that drifted, `base` receives the patch's expected old lines and
///   `theirs` receives the patch's new lines at the hunk's nominal span in
///   `ours`, so `merge_text(ours, base, theirs)` detects overlapping edits and
///   records a 3-way conflict (or merges cleanly if edits do not overlap).
pub fn synthesize_three_way(ours_bytes: &[u8], hunks: &[Hunk]) -> (Vec<u8>, Vec<u8>) {
    let ours_lines = split_lines(ours_bytes);
    let mut base_out: Vec<Vec<u8>> = Vec::with_capacity(ours_lines.len());
    let mut theirs_out: Vec<Vec<u8>> = Vec::with_capacity(ours_lines.len());
    let mut cursor = 0usize;
    let mut line_delta: isize = 0;

    for hunk in hunks {
        let old_expected = hunk_old_lines(hunk);
        let new_expected = hunk_new_lines(hunk);
        let nominal = nominal_index(hunk.old_start, hunk.old_count, line_delta, ours_lines.len());

        let (span_start, span_end) = if let Some(exact_pos) =
            find_exact_match(&ours_lines, &old_expected, cursor, nominal)
        {
            (exact_pos, exact_pos.saturating_add(old_expected.len()))
        } else {
            let start = nominal.max(cursor).min(ours_lines.len());
            let end = start
                .saturating_add(old_expected.len())
                .min(ours_lines.len());
            (start, end)
        };

        if let Some(unchanged) = ours_lines.get(cursor..span_start) {
            for &line in unchanged {
                base_out.push(line.to_vec());
                theirs_out.push(line.to_vec());
            }
        }

        base_out.extend(old_expected);
        theirs_out.extend(new_expected);

        cursor = span_end;
        let old_len_i = isize::try_from(hunk.old_count).unwrap_or(isize::MAX);
        let new_len_i = isize::try_from(hunk.new_count).unwrap_or(isize::MAX);
        line_delta = line_delta
            .saturating_add(new_len_i)
            .saturating_sub(old_len_i);
    }

    if let Some(tail) = ours_lines.get(cursor..) {
        for &line in tail {
            base_out.push(line.to_vec());
            theirs_out.push(line.to_vec());
        }
    }

    (join_lines(&base_out), join_lines(&theirs_out))
}

/// Synthesizes `(base_bytes, theirs_bytes)` directly from patch hunks when the
/// target file is absent from the working copy under `--3way`.
pub fn synthesize_absent_file_three_way(hunks: &[Hunk]) -> (Vec<u8>, Vec<u8>) {
    let mut base_out = Vec::new();
    let mut theirs_out = Vec::new();
    for hunk in hunks {
        base_out.extend(hunk_old_lines(hunk));
        theirs_out.extend(hunk_new_lines(hunk));
    }
    (join_lines(&base_out), join_lines(&theirs_out))
}

fn hunk_old_lines(hunk: &Hunk) -> Vec<Vec<u8>> {
    hunk.lines
        .iter()
        .filter_map(|line| match line.kind {
            HunkLineKind::Context | HunkLineKind::Delete => Some(line.to_bytes()),
            HunkLineKind::Add => None,
        })
        .collect()
}

fn hunk_new_lines(hunk: &Hunk) -> Vec<Vec<u8>> {
    hunk.lines
        .iter()
        .filter_map(|line| match line.kind {
            HunkLineKind::Context | HunkLineKind::Add => Some(line.to_bytes()),
            HunkLineKind::Delete => None,
        })
        .collect()
}

fn nominal_index(
    old_start: usize,
    old_count: usize,
    line_delta: isize,
    total_lines: usize,
) -> usize {
    let base_idx = if old_count == 0 {
        old_start
    } else {
        old_start.saturating_sub(1)
    };
    let shifted = if line_delta >= 0 {
        base_idx.saturating_add(line_delta.unsigned_abs())
    } else {
        base_idx.saturating_sub(line_delta.unsigned_abs())
    };
    shifted.min(total_lines)
}

fn find_exact_match(
    haystack: &[&[u8]],
    needle: &[Vec<u8>],
    min_pos: usize,
    nominal: usize,
) -> Option<usize> {
    find_match_with(haystack, needle, min_pos, nominal, matches_at)
}

fn find_normalized_match(
    haystack: &[&[u8]],
    needle: &[Vec<u8>],
    min_pos: usize,
    nominal: usize,
) -> Option<usize> {
    find_match_with(haystack, needle, min_pos, nominal, matches_at_normalized)
}

type LineMatcher = fn(&[&[u8]], &[Vec<u8>], usize) -> bool;

fn find_match_with(
    haystack: &[&[u8]],
    needle: &[Vec<u8>],
    min_pos: usize,
    nominal: usize,
    matcher: LineMatcher,
) -> Option<usize> {
    if needle.is_empty() {
        let clamped = nominal.max(min_pos).min(haystack.len());
        return Some(clamped);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let max_start = haystack.len().saturating_sub(needle.len());
    if min_pos > max_start {
        return None;
    }

    let start = nominal.clamp(min_pos, max_start);
    if matcher(haystack, needle, start) {
        return Some(start);
    }

    let max_offset = start
        .saturating_sub(min_pos)
        .max(max_start.saturating_sub(start));
    for offset in 1..=max_offset {
        if let Some(before) = start.checked_sub(offset)
            && before >= min_pos
            && matcher(haystack, needle, before)
        {
            return Some(before);
        }
        let after = start.saturating_add(offset);
        if after <= max_start && matcher(haystack, needle, after) {
            return Some(after);
        }
    }
    None
}

fn matches_at(haystack: &[&[u8]], needle: &[Vec<u8>], pos: usize) -> bool {
    let end = pos.saturating_add(needle.len());
    let Some(slice) = haystack.get(pos..end) else {
        return false;
    };
    slice
        .iter()
        .zip(needle.iter())
        .all(|(actual, expected)| *actual == expected.as_slice())
}

fn matches_at_normalized(haystack: &[&[u8]], needle: &[Vec<u8>], pos: usize) -> bool {
    let end = pos.saturating_add(needle.len());
    let Some(slice) = haystack.get(pos..end) else {
        return false;
    };
    slice
        .iter()
        .zip(needle.iter())
        .all(|(actual, expected)| normalize_line_ending(actual) == normalize_line_ending(expected))
}

fn normalize_line_ending(line: &[u8]) -> (&[u8], bool) {
    if let Some(rest) = line.strip_suffix(b"\r\n") {
        (rest, true)
    } else if let Some(rest) = line.strip_suffix(b"\n") {
        (rest, true)
    } else {
        (line, false)
    }
}

fn classify_line_ending_mismatch<T: AsRef<[u8]>>(
    actual_lines: &[&[u8]],
    expected_lines: &[T],
) -> Option<LineEndingMismatch> {
    if actual_lines.len() != expected_lines.len() {
        return None;
    }
    let mut patch_crlf_wc_lf = false;
    let mut patch_lf_wc_crlf = false;
    for (&actual, expected) in actual_lines.iter().zip(expected_lines.iter()) {
        let expected = expected.as_ref();
        if normalize_line_ending(actual) != normalize_line_ending(expected) {
            return None;
        }
        let actual_crlf = actual.ends_with(b"\r\n");
        let expected_crlf = expected.ends_with(b"\r\n");
        if expected_crlf && !actual_crlf {
            patch_crlf_wc_lf = true;
        } else if !expected_crlf && actual_crlf {
            patch_lf_wc_crlf = true;
        }
    }
    match (patch_crlf_wc_lf, patch_lf_wc_crlf) {
        (true, false) => Some(LineEndingMismatch::PatchCrlfWorkingCopyLf),
        (false, true) => Some(LineEndingMismatch::PatchLfWorkingCopyCrlf),
        (true, true) => Some(LineEndingMismatch::Mixed),
        (false, false) => None,
    }
}

fn join_lines(lines: &[Vec<u8>]) -> Vec<u8> {
    let cap = lines
        .iter()
        .fold(0usize, |acc, line| acc.saturating_add(line.len()));
    let mut out = Vec::with_capacity(cap);
    for line in lines {
        out.extend_from_slice(line);
    }
    out
}
