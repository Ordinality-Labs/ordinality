//! Zero-panic line-level diff for `ord file annotate`, `ord agent diff`, and
//! `ord agent show`.
//!
//! Uses Myers' O(ND) shortest-edit-script algorithm after stripping common
//! prefix and suffix lines, returning sorted matching `(parent_idx, child_idx)`
//! pairs for lines unchanged between `parent` and `child`, and building
//! unified diff hunks and insertion/deletion counts on top of those matches.

use std::fmt::Write as _;

use crate::wc::merge::split_lines;

/// Default number of unchanged context lines around each unified diff hunk.
pub(crate) const DEFAULT_CONTEXT_LINES: usize = 3;

/// Maximum Myers edit distance before falling back to prefix/suffix matching.
pub(crate) const MAX_EDIT_DISTANCE: usize = 4_096;

/// Line-level unified diff and statistics for two UTF-8 text byte slices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TextDiff {
    /// Number of inserted lines in `after`.
    pub(crate) insertions: usize,
    /// Number of deleted lines from `before`.
    pub(crate) deletions: usize,
    /// Formatted unified diff hunks (`@@ -a,b +c,d @@` and body lines).
    pub(crate) hunks: String,
}

/// Computes line-level insertion/deletion counts and unified diff hunks between
/// `before` and `after` using [`match_lines`].
pub(crate) fn diff_text_lines(before: &[u8], after: &[u8], context: usize) -> TextDiff {
    let old_lines = split_lines(before);
    let new_lines = split_lines(after);
    let matches = match_lines(&old_lines, &new_lines);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum EditOp {
        Equal(usize, usize),
        Delete(usize),
        Insert(usize),
    }

    let mut ops = Vec::with_capacity(old_lines.len().saturating_add(new_lines.len()));
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;
    let mut insertions = 0usize;
    let mut deletions = 0usize;

    for (m_old, m_new) in matches {
        while old_pos < m_old {
            ops.push(EditOp::Delete(old_pos));
            old_pos = old_pos.saturating_add(1);
            deletions = deletions.saturating_add(1);
        }
        while new_pos < m_new {
            ops.push(EditOp::Insert(new_pos));
            new_pos = new_pos.saturating_add(1);
            insertions = insertions.saturating_add(1);
        }
        ops.push(EditOp::Equal(m_old, m_new));
        old_pos = m_old.saturating_add(1);
        new_pos = m_new.saturating_add(1);
    }
    while old_pos < old_lines.len() {
        ops.push(EditOp::Delete(old_pos));
        old_pos = old_pos.saturating_add(1);
        deletions = deletions.saturating_add(1);
    }
    while new_pos < new_lines.len() {
        ops.push(EditOp::Insert(new_pos));
        new_pos = new_pos.saturating_add(1);
        insertions = insertions.saturating_add(1);
    }

    // Collect windows of `ops` indices around non-Equal runs, merging overlapping windows.
    let mut windows: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0usize;
    while let Some(op) = ops.get(idx) {
        if matches!(op, EditOp::Equal(_, _)) {
            idx = idx.saturating_add(1);
            continue;
        }
        let change_start = idx;
        while ops
            .get(idx)
            .is_some_and(|item| !matches!(item, EditOp::Equal(_, _)))
        {
            idx = idx.saturating_add(1);
        }
        let change_end = idx;
        let win_start = change_start.saturating_sub(context);
        let win_end = change_end.saturating_add(context).min(ops.len());
        if let Some(last) = windows.last_mut() {
            if win_start <= last.1 {
                last.1 = last.1.max(win_end);
                continue;
            }
        }
        windows.push((win_start, win_end));
    }

    let mut hunks = String::new();
    for (win_start, win_end) in windows {
        let Some(slice) = ops.get(win_start..win_end) else {
            continue;
        };
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        let mut first_old: Option<usize> = None;
        let mut first_new: Option<usize> = None;

        for op in slice {
            match *op {
                EditOp::Equal(oi, ni) => {
                    if first_old.is_none() {
                        first_old = Some(oi);
                    }
                    if first_new.is_none() {
                        first_new = Some(ni);
                    }
                    old_count = old_count.saturating_add(1);
                    new_count = new_count.saturating_add(1);
                }
                EditOp::Delete(oi) => {
                    if first_old.is_none() {
                        first_old = Some(oi);
                    }
                    old_count = old_count.saturating_add(1);
                }
                EditOp::Insert(ni) => {
                    if first_new.is_none() {
                        first_new = Some(ni);
                    }
                    new_count = new_count.saturating_add(1);
                }
            }
        }

        // Standard unified diff 1-based start line (or 0 when count == 0 at start).
        let old_start = match first_old {
            Some(oi) => oi.saturating_add(1),
            None => 0,
        };
        let new_start = match first_new {
            Some(ni) => ni.saturating_add(1),
            None => 0,
        };

        let _ = writeln!(
            hunks,
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        );
        for op in slice {
            match *op {
                EditOp::Equal(oi, _) => {
                    if let Some(line) = old_lines.get(oi) {
                        push_diff_line(&mut hunks, ' ', line);
                    }
                }
                EditOp::Delete(oi) => {
                    if let Some(line) = old_lines.get(oi) {
                        push_diff_line(&mut hunks, '-', line);
                    }
                }
                EditOp::Insert(ni) => {
                    if let Some(line) = new_lines.get(ni) {
                        push_diff_line(&mut hunks, '+', line);
                    }
                }
            }
        }
    }

    TextDiff {
        insertions,
        deletions,
        hunks,
    }
}

fn push_diff_line(out: &mut String, prefix: char, line: &[u8]) {
    out.push(prefix);
    let text = String::from_utf8_lossy(line);
    if let Some(stripped) = text.strip_suffix('\n') {
        out.push_str(stripped);
        out.push('\n');
    } else {
        out.push_str(&text);
        out.push('\n');
        out.push_str("\\ No newline at end of file\n");
    }
}

/// Returns sorted `(parent_idx, child_idx)` pairs of matching lines between
/// `parent` and `child`.
pub(crate) fn match_lines(parent: &[&[u8]], child: &[&[u8]]) -> Vec<(usize, usize)> {
    let mut prefix_len = 0usize;
    let min_len = parent.len().min(child.len());
    while prefix_len < min_len {
        if parent.get(prefix_len) == child.get(prefix_len) {
            prefix_len = prefix_len.saturating_add(1);
        } else {
            break;
        }
    }

    let mut suffix_len = 0usize;
    let max_suffix = min_len.saturating_sub(prefix_len);
    while suffix_len < max_suffix {
        let p_idx = parent.len().saturating_sub(1).saturating_sub(suffix_len);
        let c_idx = child.len().saturating_sub(1).saturating_sub(suffix_len);
        if parent.get(p_idx) == child.get(c_idx) {
            suffix_len = suffix_len.saturating_add(1);
        } else {
            break;
        }
    }

    let mut matches = Vec::with_capacity(min_len);
    for i in 0..prefix_len {
        matches.push((i, i));
    }

    let p_end = parent.len().saturating_sub(suffix_len);
    let c_end = child.len().saturating_sub(suffix_len);
    let p_mid = parent.get(prefix_len..p_end).unwrap_or(&[]);
    let c_mid = child.get(prefix_len..c_end).unwrap_or(&[]);

    if !p_mid.is_empty() && !c_mid.is_empty() {
        for (pi, ci) in myers_matches(p_mid, c_mid) {
            matches.push((prefix_len.saturating_add(pi), prefix_len.saturating_add(ci)));
        }
    }

    for i in 0..suffix_len {
        matches.push((p_end.saturating_add(i), c_end.saturating_add(i)));
    }

    matches
}

/// Computes matching `(a_idx, b_idx)` pairs for `a` and `b` using Myers' O(ND)
/// algorithm. Returns an empty vec if the edit distance exceeds
/// [`MAX_EDIT_DISTANCE`].
fn myers_matches(a: &[&[u8]], b: &[&[u8]]) -> Vec<(usize, usize)> {
    let n = a.len();
    let m = b.len();
    let max_d = n.saturating_add(m).min(MAX_EDIT_DISTANCE);
    let offset = max_d;
    let v_len = max_d.saturating_mul(2).saturating_add(1);
    let mut v = vec![0usize; v_len];
    let mut trace: Vec<Vec<usize>> = Vec::new();

    let mut found_d: Option<usize> = None;
    for d in 0..=max_d {
        trace.push(v.clone());
        let mut k_offset = 0usize;
        while k_offset <= d.saturating_mul(2) {
            // k = k_offset - d (in signed coordinates); index in v is offset + k = offset + k_offset - d.
            let v_idx = offset.saturating_add(k_offset).saturating_sub(d);

            let go_down = if k_offset == 0 {
                true
            } else if k_offset == d.saturating_mul(2) {
                false
            } else {
                let left = v.get(v_idx.saturating_sub(1)).copied().unwrap_or(0);
                let right = v.get(v_idx.saturating_add(1)).copied().unwrap_or(0);
                left < right
            };

            let mut x = if go_down {
                v.get(v_idx.saturating_add(1)).copied().unwrap_or(0)
            } else {
                v.get(v_idx.saturating_sub(1))
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1)
            };

            // y = x - k = x + d - k_offset
            let Some(mut y) = x.checked_add(d).and_then(|s| s.checked_sub(k_offset)) else {
                k_offset = k_offset.saturating_add(2);
                continue;
            };

            while x < n && y < m && a.get(x) == b.get(y) {
                x = x.saturating_add(1);
                y = y.saturating_add(1);
            }

            if let Some(slot) = v.get_mut(v_idx) {
                *slot = x;
            }

            if x >= n && y >= m {
                found_d = Some(d);
                break;
            }

            k_offset = k_offset.saturating_add(2);
        }
        if found_d.is_some() {
            break;
        }
    }

    let Some(final_d) = found_d else {
        return Vec::new();
    };

    // Backtrack from (n, m) through `trace` to collect diagonal (matching) steps.
    let mut x = n;
    let mut y = m;
    let mut reversed_matches: Vec<(usize, usize)> = Vec::new();

    for d in (1..=final_d).rev() {
        let Some(prev_v) = trace.get(d) else {
            break;
        };
        // k = x - y; v_idx = offset + x - y
        let v_idx = offset.saturating_add(x).saturating_sub(y);
        // k == -d  <=>  x + d == y
        // k == +d  <=>  x == y + d
        let at_neg_d = x.saturating_add(d) == y;
        let at_pos_d = x == y.saturating_add(d);

        let go_down = if at_neg_d {
            true
        } else if at_pos_d {
            false
        } else {
            let left = prev_v.get(v_idx.saturating_sub(1)).copied().unwrap_or(0);
            let right = prev_v.get(v_idx.saturating_add(1)).copied().unwrap_or(0);
            left < right
        };

        let prev_x = if go_down {
            prev_v.get(v_idx.saturating_add(1)).copied().unwrap_or(0)
        } else {
            prev_v.get(v_idx.saturating_sub(1)).copied().unwrap_or(0)
        };
        let prev_y = if go_down {
            // prev_k = k + 1 => prev_y = prev_x - (k + 1) = prev_x + y - x - 1
            prev_x.saturating_add(y).saturating_sub(x).saturating_sub(1)
        } else {
            // prev_k = k - 1 => prev_y = prev_x - (k - 1) = prev_x + y - x + 1
            prev_x.saturating_add(y).saturating_add(1).saturating_sub(x)
        };

        // Diagonal steps after the edit step.
        while x > prev_x && y > prev_y {
            x = x.saturating_sub(1);
            y = y.saturating_sub(1);
            reversed_matches.push((x, y));
        }

        // The edit step itself (insert or delete).
        x = prev_x;
        y = prev_y;
    }

    // Remaining diagonal steps at d == 0.
    while x > 0 && y > 0 {
        x = x.saturating_sub(1);
        y = y.saturating_sub(1);
        reversed_matches.push((x, y));
    }

    reversed_matches.reverse();
    reversed_matches
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_slices<'a>(lines: &'a [&'a str]) -> Vec<&'a [u8]> {
        lines.iter().map(|s| s.as_bytes()).collect()
    }

    #[test]
    fn identical_slices_match_every_line() {
        let a = to_slices(&["one", "two", "three"]);
        assert_eq!(match_lines(&a, &a), vec![(0, 0), (1, 1), (2, 2)]);
    }

    #[test]
    fn empty_slices_produce_no_matches() {
        let empty: Vec<&[u8]> = Vec::new();
        let non_empty = to_slices(&["a", "b"]);
        assert_eq!(match_lines(&empty, &empty), Vec::new());
        assert_eq!(match_lines(&empty, &non_empty), Vec::new());
        assert_eq!(match_lines(&non_empty, &empty), Vec::new());
    }

    #[test]
    fn middle_insertion_and_deletion_preserve_surrounding_lines() {
        let parent = to_slices(&["a", "b", "c", "d"]);
        let child = to_slices(&["a", "x", "c", "y", "d"]);
        assert_eq!(match_lines(&parent, &child), vec![(0, 0), (2, 2), (3, 4)]);
    }

    #[test]
    fn merge_like_additions_match_each_parent() {
        let branch_a = to_slices(&["base", "from_a"]);
        let branch_b = to_slices(&["base", "from_b"]);
        let merged = to_slices(&["base", "from_a", "from_b"]);

        assert_eq!(match_lines(&branch_a, &merged), vec![(0, 0), (1, 1)]);
        assert_eq!(match_lines(&branch_b, &merged), vec![(0, 0), (1, 2)]);
    }

    #[test]
    fn complete_replacement_matches_nothing() {
        let parent = to_slices(&["old1", "old2"]);
        let child = to_slices(&["new1", "new2", "new3"]);
        assert_eq!(match_lines(&parent, &child), Vec::new());
    }

    #[test]
    fn diff_text_lines_renders_added_deleted_and_modified_hunks() {
        let added = diff_text_lines(b"", b"one\ntwo\n", DEFAULT_CONTEXT_LINES);
        assert_eq!(added.insertions, 2);
        assert_eq!(added.deletions, 0);
        assert_eq!(added.hunks, "@@ -0,0 +1,2 @@\n+one\n+two\n");

        let deleted = diff_text_lines(b"one\ntwo\n", b"", DEFAULT_CONTEXT_LINES);
        assert_eq!(deleted.insertions, 0);
        assert_eq!(deleted.deletions, 2);
        assert_eq!(deleted.hunks, "@@ -1,2 +0,0 @@\n-one\n-two\n");

        let modified = diff_text_lines(b"a\nb\nc\nd\n", b"a\nB\nc\nd\ne\n", 1);
        assert_eq!(modified.insertions, 2);
        assert_eq!(modified.deletions, 1);
        assert!(modified.hunks.contains("@@ -1,4 +1,5 @@\n"));
        assert!(modified.hunks.contains("-b\n+B\n"));
        assert!(modified.hunks.contains("+e\n"));
    }

    #[test]
    fn diff_text_lines_marks_missing_trailing_newline() {
        let diff = diff_text_lines(b"hello", b"world", DEFAULT_CONTEXT_LINES);
        assert_eq!(diff.insertions, 1);
        assert_eq!(diff.deletions, 1);
        assert_eq!(
            diff.hunks,
            "@@ -1,1 +1,1 @@\n-hello\n\\ No newline at end of file\n+world\n\\ No newline at end of file\n"
        );
    }
}
