//! Zero-panic line-level diff for `ord file annotate`.
//!
//! Uses Myers' O(ND) shortest-edit-script algorithm after stripping common
//! prefix and suffix lines, returning sorted matching `(parent_idx, child_idx)`
//! pairs for lines unchanged between `parent` and `child`.

/// Maximum Myers edit distance before falling back to prefix/suffix matching.
pub(crate) const MAX_EDIT_DISTANCE: usize = 4_096;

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
}
