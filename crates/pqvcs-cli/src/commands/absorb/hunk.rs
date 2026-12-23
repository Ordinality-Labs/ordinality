//! Hunk extraction, blame attribution, and target-blob patching helpers for
//! `ord absorb`.

use std::collections::HashSet;
use std::ops::Range;

use pqvcs_kernel::hash::ObjectId;

use super::SkipReason;
use crate::commands::file_diff::match_lines;

/// A contiguous line-level edit hunk between a parent file and source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RawHunk {
    pub(super) old_range: Range<usize>,
    pub(super) new_range: Range<usize>,
}

/// Candidate patch to apply to one file in one ancestor revision.
#[derive(Debug, Clone)]
pub(super) struct TargetPatchHunk {
    pub(super) old_range: Range<usize>,
    pub(super) new_range: Range<usize>,
    pub(super) target_range: Range<usize>,
    pub(super) replacement: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Attribution {
    Matched {
        target_rev: ObjectId,
        target_range: Range<usize>,
    },
    Skipped(SkipReason),
}

/// Extracts contiguous line-level edit hunks from `old_lines` to `new_lines`
/// using [`match_lines`].
pub(super) fn extract_hunks(old_lines: &[&[u8]], new_lines: &[&[u8]]) -> Vec<RawHunk> {
    let matches = match_lines(old_lines, new_lines);
    let mut hunks = Vec::new();
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;

    for (m_old, m_new) in matches {
        if old_pos < m_old || new_pos < m_new {
            hunks.push(RawHunk {
                old_range: old_pos..m_old,
                new_range: new_pos..m_new,
            });
        }
        old_pos = m_old.saturating_add(1);
        new_pos = m_new.saturating_add(1);
    }
    if old_pos < old_lines.len() || new_pos < new_lines.len() {
        hunks.push(RawHunk {
            old_range: old_pos..old_lines.len(),
            new_range: new_pos..new_lines.len(),
        });
    }
    hunks
}

/// Attributes a single hunk to an eligible ancestor revision and its
/// corresponding contiguous line range in that ancestor's file.
pub(super) fn attribute_hunk(
    hunk: &RawHunk,
    old_lines: &[&[u8]],
    blame: &[Option<(ObjectId, usize)>],
    eligible_targets: &HashSet<ObjectId>,
) -> Attribution {
    if hunk.old_range.is_empty() {
        // Pure insertion: only attribute when immediately adjacent lines before
        // and after the insertion share one unique eligible ancestor revision
        // and are adjacent in that ancestor.
        let pos = hunk.old_range.start;
        if pos == 0 || pos >= old_lines.len() {
            return Attribution::Skipped(SkipReason::AmbiguousInsertion);
        }
        let Some(Some((before_rev, before_line))) = blame.get(pos.saturating_sub(1)) else {
            return Attribution::Skipped(SkipReason::AmbiguousInsertion);
        };
        let Some(Some((after_rev, after_line))) = blame.get(pos) else {
            return Attribution::Skipped(SkipReason::AmbiguousInsertion);
        };
        if before_rev != after_rev {
            return Attribution::Skipped(SkipReason::AmbiguousInsertion);
        }
        if !eligible_targets.contains(before_rev) {
            return Attribution::Skipped(SkipReason::OutsideScope);
        }
        if *after_line != before_line.saturating_add(1) {
            return Attribution::Skipped(SkipReason::PatchDoesNotApply);
        }
        return Attribution::Matched {
            target_rev: before_rev.clone(),
            target_range: *after_line..*after_line,
        };
    }

    // Modification or deletion: every affected parent line must blame to the
    // same eligible ancestor revision and map to a contiguous line range there.
    let mut unique_rev: Option<&ObjectId> = None;
    let mut first_target_line: Option<usize> = None;

    for (offset, old_idx) in hunk.old_range.clone().enumerate() {
        let Some(Some((rev, orig_line))) = blame.get(old_idx) else {
            return Attribution::Skipped(SkipReason::Ambiguous);
        };
        match unique_rev {
            None => {
                unique_rev = Some(rev);
                first_target_line = Some(*orig_line);
            }
            Some(prev_rev) => {
                if prev_rev != rev {
                    return Attribution::Skipped(SkipReason::Ambiguous);
                }
                let expected = first_target_line.unwrap_or(0).saturating_add(offset);
                if *orig_line != expected {
                    return Attribution::Skipped(SkipReason::PatchDoesNotApply);
                }
            }
        }
    }

    let Some(target_rev) = unique_rev else {
        return Attribution::Skipped(SkipReason::Ambiguous);
    };
    if !eligible_targets.contains(target_rev) {
        return Attribution::Skipped(SkipReason::OutsideScope);
    }
    let start = first_target_line.unwrap_or(0);
    let len = hunk.old_range.end.saturating_sub(hunk.old_range.start);
    Attribution::Matched {
        target_rev: target_rev.clone(),
        target_range: start..start.saturating_add(len),
    }
}

/// Verifies that `target_range` is in bounds for `target_lines` and matches
/// `old_lines[old_range]` byte-for-byte.
pub(super) fn verify_clean_target_slice(
    target_lines: &[&[u8]],
    target_range: &Range<usize>,
    old_lines: &[&[u8]],
    old_range: &Range<usize>,
) -> bool {
    if target_range.start > target_range.end || target_range.end > target_lines.len() {
        return false;
    }
    if old_range.is_empty() {
        return target_range.is_empty();
    }
    let Some(target_slice) = target_lines.get(target_range.clone()) else {
        return false;
    };
    let Some(old_slice) = old_lines.get(old_range.clone()) else {
        return false;
    };
    target_slice == old_slice
}

/// Sorts `hunks` by target range and separates non-overlapping hunks from any
/// overlapping hunks (both sides of an overlap are rejected so patching stays
/// deterministic and unambiguous).
pub(super) fn partition_non_overlapping(
    hunks: &mut Vec<TargetPatchHunk>,
) -> (Vec<TargetPatchHunk>, Vec<TargetPatchHunk>) {
    hunks.sort_by(|a, b| {
        a.target_range
            .start
            .cmp(&b.target_range.start)
            .then_with(|| a.target_range.end.cmp(&b.target_range.end))
    });

    let mut bad = vec![false; hunks.len()];
    for i in 0..hunks.len() {
        let Some(prev) = hunks.get(i) else {
            continue;
        };
        for j in i.saturating_add(1)..hunks.len() {
            let Some(next) = hunks.get(j) else {
                continue;
            };
            let overlaps = if prev.target_range.is_empty() && next.target_range.is_empty() {
                prev.target_range.start == next.target_range.start
            } else if prev.target_range.is_empty() {
                prev.target_range.start >= next.target_range.start
                    && prev.target_range.start < next.target_range.end
            } else if next.target_range.is_empty() {
                next.target_range.start >= prev.target_range.start
                    && next.target_range.start < prev.target_range.end
            } else {
                next.target_range.start < prev.target_range.end
            };
            if overlaps {
                if let Some(slot) = bad.get_mut(i) {
                    *slot = true;
                }
                if let Some(slot) = bad.get_mut(j) {
                    *slot = true;
                }
            }
        }
    }

    let mut applicable = Vec::new();
    let mut conflicting = Vec::new();
    for (idx, hunk) in hunks.drain(..).enumerate() {
        if bad.get(idx).copied().unwrap_or(false) {
            conflicting.push(hunk);
        } else {
            applicable.push(hunk);
        }
    }
    (applicable, conflicting)
}

/// Applies sorted, non-overlapping `hunks` to `target_lines` and returns the
/// patched file bytes.
pub(super) fn apply_target_hunks(target_lines: &[&[u8]], hunks: &[TargetPatchHunk]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    for hunk in hunks {
        if let Some(prefix) = target_lines.get(pos..hunk.target_range.start) {
            for line in prefix {
                out.extend_from_slice(line);
            }
        }
        for line in &hunk.replacement {
            out.extend_from_slice(line);
        }
        pos = hunk.target_range.end;
    }
    if let Some(tail) = target_lines.get(pos..) {
        for line in tail {
            out.extend_from_slice(line);
        }
    }
    out
}
