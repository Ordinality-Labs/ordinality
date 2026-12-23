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
pub(crate) struct HunkFailure {
    /// 1-based hunk index within the file patch.
    pub(crate) hunk_index: usize,
    /// Raw `@@ ... @@` hunk header for diagnostics.
    pub(crate) header: String,
    /// Human-readable reason.
    pub(crate) reason: String,
}

/// Applies all `hunks` to `original` using strict zero-fuzz matching.
///
/// Each hunk's expected old lines (context + delete) must match verbatim,
/// including trailing newline presence. If the hunk does not match at its
/// nominal line offset, an exact verbatim match is searched outward from the
/// nominal position without dropping any context lines.
pub(crate) fn apply_hunks_exact(original: &[u8], hunks: &[Hunk]) -> Result<Vec<u8>, HunkFailure> {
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

/// Applies creation hunks (from `/dev/null`) to produce new file bytes.
pub(crate) fn materialize_created_file(hunks: &[Hunk]) -> Result<Vec<u8>, HunkFailure> {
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
pub(crate) fn expected_deleted_file(hunks: &[Hunk]) -> Result<Vec<u8>, HunkFailure> {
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
pub(crate) fn synthesize_three_way(ours_bytes: &[u8], hunks: &[Hunk]) -> (Vec<u8>, Vec<u8>) {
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
pub(crate) fn synthesize_absent_file_three_way(hunks: &[Hunk]) -> (Vec<u8>, Vec<u8>) {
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
    if matches_at(haystack, needle, start) {
        return Some(start);
    }

    let max_offset = start
        .saturating_sub(min_pos)
        .max(max_start.saturating_sub(start));
    for offset in 1..=max_offset {
        if let Some(before) = start.checked_sub(offset) {
            if before >= min_pos && matches_at(haystack, needle, before) {
                return Some(before);
            }
        }
        let after = start.saturating_add(offset);
        if after <= max_start && matches_at(haystack, needle, after) {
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
