//! Bounded Myers O(ND) line diff and unified hunk grouping.
//!
//! All production arithmetic uses checked/saturating operations and all slice
//! accesses use `.get()` / `.get_mut()` so this module never panics on any
//! input. When the edit distance exceeds the configured cap, the algorithm
//! falls back cleanly to a single replacement of the trimmed differing region.

/// Default maximum edit distance explored by Myers before falling back to a
/// whole-region replacement. At 1024, peak trace memory is at most ~4 MiB.
pub const DEFAULT_MAX_EDIT_DISTANCE: usize = 1024;

/// One line-level edit operation in a diff script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditOp<'a> {
    /// Line is unchanged between old and new.
    Equal(&'a [u8]),
    /// Line was removed from old.
    Delete(&'a [u8]),
    /// Line was inserted in new.
    Insert(&'a [u8]),
}

/// One unified diff hunk with 1-based line coordinates (0 when count is 0 on
/// an empty file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hunk<'a> {
    /// Starting line number in the old file.
    pub old_start: usize,
    /// Number of old-file lines covered by this hunk.
    pub old_count: usize,
    /// Starting line number in the new file.
    pub new_start: usize,
    /// Number of new-file lines covered by this hunk.
    pub new_count: usize,
    /// Ordered edit operations inside this hunk.
    pub ops: Vec<EditOp<'a>>,
}

/// Splits `bytes` into line slices, keeping any trailing `\n` attached to its
/// line. An empty input yields an empty vector.
pub fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    bytes.split_inclusive(|&b| b == b'\n').collect()
}

/// Computes a line-level edit script between `old` and `new` using the default
/// edit-distance cap.
pub fn diff_lines<'a>(old: &[&'a [u8]], new: &[&'a [u8]]) -> Vec<EditOp<'a>> {
    diff_lines_with_limit(old, new, DEFAULT_MAX_EDIT_DISTANCE)
}

/// Computes a line-level edit script between `old` and `new`, falling back to
/// a single delete-all / insert-all replacement of the differing middle region
/// if the Myers edit distance exceeds `max_d`.
pub fn diff_lines_with_limit<'a>(
    old: &[&'a [u8]],
    new: &[&'a [u8]],
    max_d: usize,
) -> Vec<EditOp<'a>> {
    let prefix = old
        .iter()
        .zip(new.iter())
        .take_while(|(a, b)| a == b)
        .count();

    let old_after_prefix = old.get(prefix..).unwrap_or_default();
    let new_after_prefix = new.get(prefix..).unwrap_or_default();

    let suffix = old_after_prefix
        .iter()
        .rev()
        .zip(new_after_prefix.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();

    let old_mid_len = old_after_prefix.len().saturating_sub(suffix);
    let new_mid_len = new_after_prefix.len().saturating_sub(suffix);

    let old_mid = old_after_prefix.get(..old_mid_len).unwrap_or_default();
    let new_mid = new_after_prefix.get(..new_mid_len).unwrap_or_default();

    let mut ops = Vec::with_capacity(
        prefix
            .saturating_add(suffix)
            .saturating_add(old_mid.len())
            .saturating_add(new_mid.len()),
    );

    if let Some(common_prefix) = old.get(..prefix) {
        for &line in common_prefix {
            ops.push(EditOp::Equal(line));
        }
    }

    if old_mid.is_empty() {
        for &line in new_mid {
            ops.push(EditOp::Insert(line));
        }
    } else if new_mid.is_empty() {
        for &line in old_mid {
            ops.push(EditOp::Delete(line));
        }
    } else if let Some(mid_ops) = myers_core(old_mid, new_mid, max_d) {
        ops.extend(mid_ops);
    } else {
        // Edit distance exceeded the cap: fall back to whole-region replacement.
        for &line in old_mid {
            ops.push(EditOp::Delete(line));
        }
        for &line in new_mid {
            ops.push(EditOp::Insert(line));
        }
    }

    let suffix_start = old.len().saturating_sub(suffix);
    if let Some(common_suffix) = old.get(suffix_start..) {
        for &line in common_suffix {
            ops.push(EditOp::Equal(line));
        }
    }

    ops
}

/// Runs Myers' greedy shortest-edit-script search on `old` and `new` up to
/// edit distance `max_d`. Returns `None` if no path is found within `max_d`
/// or if coordinates do not fit in `u32`.
fn myers_core<'a>(old: &[&'a [u8]], new: &[&'a [u8]], max_d: usize) -> Option<Vec<EditOp<'a>>> {
    let n = old.len();
    let m = new.len();
    // Ensure coordinates fit in u32 for compact trace storage.
    u32::try_from(n).ok()?;
    u32::try_from(m).ok()?;

    let limit = max_d.min(n.saturating_add(m));
    let offset = limit;
    let v_len = limit.checked_mul(2)?.checked_add(1)?;
    let mut v: Vec<u32> = vec![0; v_len];
    let mut trace: Vec<Vec<u32>> = Vec::new();

    let mut found_d: Option<usize> = None;

    for d in 0..=limit {
        // Snapshot the slice of `v` covering k in [-d..=d] (indices [offset-d..=offset+d]).
        let lo = offset.checked_sub(d)?;
        let hi = offset.checked_add(d)?;
        let snapshot = v.get(lo..=hi)?.to_vec();
        trace.push(snapshot);

        // Iterate k from -d to +d in steps of 2 using an unsigned step index `step` in 0..=d.
        // k = 2 * step - d, so array index in `v` is `offset + k = (offset - d) + 2 * step`.
        for step in 0..=d {
            let idx = lo.checked_add(step.checked_mul(2)?)?;

            let move_down = if step == 0 {
                true
            } else if step == d {
                false
            } else {
                let left = v.get(idx.checked_sub(1)?).copied()?;
                let right = v.get(idx.checked_add(1)?).copied()?;
                left < right
            };

            let mut x: usize = if move_down {
                usize::try_from(v.get(idx.checked_add(1)?).copied()?).ok()?
            } else {
                usize::try_from(v.get(idx.checked_sub(1)?).copied()?)
                    .ok()?
                    .checked_add(1)?
            };

            // y = x - k = x + d - 2 * step
            let mut y: usize = x.checked_add(d)?.checked_sub(step.checked_mul(2)?)?;

            // Follow diagonal (matching lines).
            while x < n && y < m && old.get(x) == new.get(y) {
                x = x.checked_add(1)?;
                y = y.checked_add(1)?;
            }

            let slot = v.get_mut(idx)?;
            *slot = u32::try_from(x).ok()?;

            if x >= n && y >= m {
                found_d = Some(d);
                break;
            }
        }

        if found_d.is_some() {
            break;
        }
    }

    let final_d = found_d?;
    backtrack(old, new, &trace, final_d)
}

/// Reconstructs the edit script by walking backwards through `trace`.
fn backtrack<'a>(
    old: &[&'a [u8]],
    new: &[&'a [u8]],
    trace: &[Vec<u32>],
    final_d: usize,
) -> Option<Vec<EditOp<'a>>> {
    let mut x = old.len();
    let mut y = new.len();
    let mut rev_ops: Vec<EditOp<'a>> = Vec::with_capacity(x.saturating_add(y));

    for d in (1..=final_d).rev() {
        let prev_v = trace.get(d)?;
        // In `prev_v`, index `i` represents `k = i - d` (i.e. `i = k + d = x - y + d`).
        let k_plus_d = x.checked_add(d)?.checked_sub(y)?;

        let prev_is_down = if k_plus_d == 0 {
            true
        } else if k_plus_d == d.checked_mul(2)? {
            false
        } else {
            let left = prev_v.get(k_plus_d.checked_sub(1)?).copied()?;
            let right = prev_v.get(k_plus_d.checked_add(1)?).copied()?;
            left < right
        };

        let prev_k_plus_d = if prev_is_down {
            k_plus_d.checked_add(1)?
        } else {
            k_plus_d.checked_sub(1)?
        };

        let prev_x = usize::try_from(prev_v.get(prev_k_plus_d).copied()?).ok()?;
        // prev_y = prev_x - prev_k = prev_x + d - prev_k_plus_d
        let prev_y = prev_x.checked_add(d)?.checked_sub(prev_k_plus_d)?;

        while x > prev_x && y > prev_y {
            x = x.checked_sub(1)?;
            y = y.checked_sub(1)?;
            rev_ops.push(EditOp::Equal(old.get(x)?));
        }

        if x == prev_x {
            y = y.checked_sub(1)?;
            rev_ops.push(EditOp::Insert(new.get(y)?));
        } else {
            x = x.checked_sub(1)?;
            rev_ops.push(EditOp::Delete(old.get(x)?));
        }
    }

    while x > 0 && y > 0 {
        x = x.checked_sub(1)?;
        y = y.checked_sub(1)?;
        rev_ops.push(EditOp::Equal(old.get(x)?));
    }

    rev_ops.reverse();
    Some(rev_ops)
}

/// Groups an edit script into unified diff hunks with `context` surrounding
/// equal lines. Adjacent hunks whose context windows overlap or touch are
/// merged into a single hunk.
pub fn group_hunks<'a>(ops: &[EditOp<'a>], context: usize) -> Vec<Hunk<'a>> {
    // Annotate each op with its 0-based (old_pos, new_pos) before the op.
    let mut positions: Vec<(usize, usize)> = Vec::with_capacity(ops.len());
    let mut old_pos: usize = 0;
    let mut new_pos: usize = 0;
    for op in ops {
        positions.push((old_pos, new_pos));
        match op {
            EditOp::Equal(_) => {
                old_pos = old_pos.saturating_add(1);
                new_pos = new_pos.saturating_add(1);
            }
            EditOp::Delete(_) => {
                old_pos = old_pos.saturating_add(1);
            }
            EditOp::Insert(_) => {
                new_pos = new_pos.saturating_add(1);
            }
        }
    }

    // Collect contiguous ranges of non-equal ops, expanded by `context` on each side.
    let mut windows: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0;
    while idx < ops.len() {
        let is_change = matches!(ops.get(idx), Some(EditOp::Delete(_) | EditOp::Insert(_)));
        if !is_change {
            idx = idx.saturating_add(1);
            continue;
        }
        let change_start = idx;
        while matches!(ops.get(idx), Some(EditOp::Delete(_) | EditOp::Insert(_))) {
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

    let mut hunks = Vec::with_capacity(windows.len());
    for (start, end) in windows {
        let slice = ops.get(start..end).unwrap_or_default();
        let (base_old, base_new) = positions.get(start).copied().unwrap_or((0, 0));

        let mut old_count: usize = 0;
        let mut new_count: usize = 0;
        for op in slice {
            match op {
                EditOp::Equal(_) => {
                    old_count = old_count.saturating_add(1);
                    new_count = new_count.saturating_add(1);
                }
                EditOp::Delete(_) => {
                    old_count = old_count.saturating_add(1);
                }
                EditOp::Insert(_) => {
                    new_count = new_count.saturating_add(1);
                }
            }
        }

        // Standard unified diff convention: 1-based start when count > 0;
        // when count == 0, `base` (0 for empty file, or the preceding line number).
        let old_start = if old_count == 0 {
            base_old
        } else {
            base_old.saturating_add(1)
        };
        let new_start = if new_count == 0 {
            base_new
        } else {
            base_new.saturating_add(1)
        };

        hunks.push(Hunk {
            old_start,
            old_count,
            new_start,
            new_count,
            ops: slice.to_vec(),
        });
    }

    hunks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_ops<'a>(ops: &[EditOp<'a>]) -> (Vec<&'a [u8]>, Vec<&'a [u8]>) {
        let mut old_out = Vec::new();
        let mut new_out = Vec::new();
        for op in ops {
            match *op {
                EditOp::Equal(l) => {
                    old_out.push(l);
                    new_out.push(l);
                }
                EditOp::Delete(l) => old_out.push(l),
                EditOp::Insert(l) => new_out.push(l),
            }
        }
        (old_out, new_out)
    }

    #[test]
    fn empty_and_identical_files_produce_no_hunks() {
        let empty = split_lines(b"");
        let ops = diff_lines(&empty, &empty);
        assert!(ops.is_empty());
        assert!(group_hunks(&ops, 3).is_empty());

        let same = split_lines(b"a\nb\nc\n");
        let ops = diff_lines(&same, &same);
        assert!(group_hunks(&ops, 3).is_empty());
    }

    #[test]
    fn simple_edit_reconstructs_both_sides() {
        let old = split_lines(b"a\nb\nc\nd\ne\n");
        let new = split_lines(b"a\nx\nc\nd\ne\nf\n");
        let ops = diff_lines(&old, &new);
        let (rebuilt_old, rebuilt_new) = apply_ops(&ops);
        assert_eq!(rebuilt_old, old);
        assert_eq!(rebuilt_new, new);

        let hunks = group_hunks(&ops, 1);
        assert_eq!(hunks.len(), 2);
        assert_eq!(hunks[0].old_start, 1);
        assert_eq!(hunks[0].old_count, 3);
        assert_eq!(hunks[0].new_start, 1);
        assert_eq!(hunks[0].new_count, 3);
        assert_eq!(hunks[1].old_start, 5);
        assert_eq!(hunks[1].old_count, 1);
        assert_eq!(hunks[1].new_start, 5);
        assert_eq!(hunks[1].new_count, 2);
    }

    #[test]
    fn overlapping_context_merges_into_one_hunk() {
        let old = split_lines(b"1\n2\n3\n4\n5\n");
        let new = split_lines(b"1\nX\n3\nY\n5\n");
        let ops = diff_lines(&old, &new);
        let hunks = group_hunks(&ops, 3);
        assert_eq!(hunks.len(), 1);
        assert_eq!(hunks[0].old_start, 1);
        assert_eq!(hunks[0].old_count, 5);
        assert_eq!(hunks[0].new_start, 1);
        assert_eq!(hunks[0].new_count, 5);
    }

    #[test]
    fn edit_distance_cap_falls_back_cleanly() {
        let old_text: Vec<String> = (0..20).map(|i| format!("old-{i}\n")).collect();
        let new_text: Vec<String> = (0..20).map(|i| format!("new-{i}\n")).collect();
        let old: Vec<&[u8]> = old_text.iter().map(|s| s.as_bytes()).collect();
        let new: Vec<&[u8]> = new_text.iter().map(|s| s.as_bytes()).collect();

        // Cap at 4 (far below the 40 edits required) -> whole-region replacement.
        let ops = diff_lines_with_limit(&old, &new, 4);
        let (rebuilt_old, rebuilt_new) = apply_ops(&ops);
        assert_eq!(rebuilt_old, old);
        assert_eq!(rebuilt_new, new);
        assert_eq!(ops.len(), 40);
        assert!(ops[..20].iter().all(|op| matches!(op, EditOp::Delete(_))));
        assert!(ops[20..].iter().all(|op| matches!(op, EditOp::Insert(_))));
    }

    #[test]
    fn missing_trailing_newline_is_detected() {
        let old = split_lines(b"hello");
        let new = split_lines(b"hello\n");
        let ops = diff_lines(&old, &new);
        let hunks = group_hunks(&ops, 3);
        assert_eq!(hunks.len(), 1);
        assert_eq!(
            hunks[0].ops,
            vec![EditOp::Delete(b"hello"), EditOp::Insert(b"hello\n")]
        );
    }
}
