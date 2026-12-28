//! Line-matching and ignored-revision hunk-range pass-through helpers for [`super`].

use crate::wc::myers::collect_matches;

use super::{split_blame_lines, PendingLines};

/// Computes `(parent_start, child_start, len)` line match runs between
/// `parent_bytes` and `child_bytes`.
///
/// When `ignore_all_space` is `false`, performs fast byte-level prefix/suffix
/// trimming before calling [`split_blame_lines`] and [`collect_matches`].
/// When `ignore_all_space` is `true`, bypasses byte-exact trimming and compares
/// ASCII-whitespace-stripped lines.
pub(super) fn match_blame_runs(
    parent_bytes: &[u8],
    child_bytes: &[u8],
    ignore_all_space: bool,
) -> Vec<(usize, usize, usize)> {
    if parent_bytes.is_empty() || child_bytes.is_empty() {
        return Vec::new();
    }
    let p_trimmed = parent_bytes.strip_suffix(b"\n").unwrap_or(parent_bytes);
    let c_trimmed = child_bytes.strip_suffix(b"\n").unwrap_or(child_bytes);
    if p_trimmed == c_trimmed {
        let total = p_trimmed
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            .saturating_add(1);
        return vec![(0, 0, total)];
    }

    if ignore_all_space {
        return match_blame_runs_ignore_space(parent_bytes, child_bytes);
    }

    // Trim byte-identical leading lines.
    let common_prefix = p_trimmed
        .iter()
        .zip(c_trimmed.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let prefix_byte_end = p_trimmed
        .get(..common_prefix)
        .and_then(|s| s.iter().rposition(|&b| b == b'\n'))
        .map_or(0, |pos| pos.saturating_add(1));

    let prefix_lines = p_trimmed
        .get(..prefix_byte_end)
        .map_or(0, |s| s.iter().filter(|&&b| b == b'\n').count());
    let p_rem = p_trimmed.get(prefix_byte_end..).unwrap_or(&[]);
    let c_rem = c_trimmed.get(prefix_byte_end..).unwrap_or(&[]);

    // Trim byte-identical trailing lines aligned to `\n` boundaries.
    let common_suffix = p_rem
        .iter()
        .rev()
        .zip(c_rem.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let mut p_suf = p_rem.len().saturating_sub(common_suffix);
    let mut c_suf = c_rem.len().saturating_sub(common_suffix);
    let p_is_boundary = p_suf == 0 || p_rem.get(p_suf.saturating_sub(1)) == Some(&b'\n');
    let c_is_boundary = c_suf == 0 || c_rem.get(c_suf.saturating_sub(1)) == Some(&b'\n');
    if !(p_is_boundary && c_is_boundary) {
        if let Some(rel) = p_rem
            .get(p_suf..)
            .and_then(|s| s.iter().position(|&b| b == b'\n'))
        {
            let adv = rel.saturating_add(1);
            p_suf = p_suf.saturating_add(adv);
            c_suf = c_suf.saturating_add(adv);
        } else {
            p_suf = p_rem.len();
            c_suf = c_rem.len();
        }
    }

    let suffix_slice = p_rem.get(p_suf..).unwrap_or(&[]);
    let suffix_lines = if suffix_slice.is_empty() {
        0
    } else {
        suffix_slice
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            .saturating_add(1)
    };

    let p_mid_bytes = p_rem.get(..p_suf).unwrap_or(&[]);
    let c_mid_bytes = c_rem.get(..c_suf).unwrap_or(&[]);
    let p_mid_lines = if p_mid_bytes.is_empty() {
        Vec::new()
    } else if suffix_lines > 0 {
        // `p_mid_bytes` ends with `\n`, so `split_blame_lines` strips that separator cleanly.
        split_blame_lines(p_mid_bytes)
    } else {
        p_mid_bytes
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .collect()
    };
    let c_mid_lines = if c_mid_bytes.is_empty() {
        Vec::new()
    } else if suffix_lines > 0 {
        split_blame_lines(c_mid_bytes)
    } else {
        c_mid_bytes
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .collect()
    };

    let mut runs: Vec<(usize, usize, usize)> = Vec::new();
    if prefix_lines > 0 {
        runs.push((0, 0, prefix_lines));
    }

    if !p_mid_lines.is_empty() && !c_mid_lines.is_empty() {
        let mut mid_runs = Vec::new();
        collect_matches(
            &p_mid_lines,
            0,
            p_mid_lines.len(),
            &c_mid_lines,
            0,
            c_mid_lines.len(),
            &mut mid_runs,
        );
        for (pa, cb, len) in mid_runs {
            push_match_run(
                &mut runs,
                prefix_lines.saturating_add(pa),
                prefix_lines.saturating_add(cb),
                len,
            );
        }
    }

    if suffix_lines > 0 {
        push_match_run(
            &mut runs,
            prefix_lines.saturating_add(p_mid_lines.len()),
            prefix_lines.saturating_add(c_mid_lines.len()),
            suffix_lines,
        );
    }

    runs
}

fn strip_all_space(line: &[u8]) -> Vec<u8> {
    line.iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect()
}

fn match_blame_runs_ignore_space(
    parent_bytes: &[u8],
    child_bytes: &[u8],
) -> Vec<(usize, usize, usize)> {
    let p_norm: Vec<Vec<u8>> = split_blame_lines(parent_bytes)
        .into_iter()
        .map(strip_all_space)
        .collect();
    let c_norm: Vec<Vec<u8>> = split_blame_lines(child_bytes)
        .into_iter()
        .map(strip_all_space)
        .collect();
    let p_slices: Vec<&[u8]> = p_norm.iter().map(Vec::as_slice).collect();
    let c_slices: Vec<&[u8]> = c_norm.iter().map(Vec::as_slice).collect();

    let prefix_lines = p_slices
        .iter()
        .zip(c_slices.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let p_rem_len = p_slices.len().saturating_sub(prefix_lines);
    let c_rem_len = c_slices.len().saturating_sub(prefix_lines);
    let suffix_lines = p_slices
        .get(prefix_lines..)
        .unwrap_or(&[])
        .iter()
        .rev()
        .zip(c_slices.get(prefix_lines..).unwrap_or(&[]).iter().rev())
        .take_while(|(a, b)| a == b)
        .count()
        .min(p_rem_len.min(c_rem_len));

    let p_mid_end = p_slices.len().saturating_sub(suffix_lines);
    let c_mid_end = c_slices.len().saturating_sub(suffix_lines);

    let mut runs = Vec::new();
    if prefix_lines > 0 {
        runs.push((0, 0, prefix_lines));
    }
    if prefix_lines < p_mid_end && prefix_lines < c_mid_end {
        let mut mid_runs = Vec::new();
        collect_matches(
            &p_slices,
            prefix_lines,
            p_mid_end,
            &c_slices,
            prefix_lines,
            c_mid_end,
            &mut mid_runs,
        );
        for (pa, cb, len) in mid_runs {
            push_match_run(&mut runs, pa, cb, len);
        }
    }
    if suffix_lines > 0 {
        push_match_run(&mut runs, p_mid_end, c_mid_end, suffix_lines);
    }
    runs
}

fn push_match_run(out: &mut Vec<(usize, usize, usize)>, a: usize, b: usize, len: usize) {
    if len == 0 {
        return;
    }
    if let Some((last_a, last_b, last_len)) = out.last_mut()
        && last_a.saturating_add(*last_len) == a
        && last_b.saturating_add(*last_len) == b
    {
        *last_len = last_len.saturating_add(len);
        return;
    }
    out.push((a, b, len));
}

#[derive(Debug, Clone, Copy)]
struct HunkRange {
    p_start: usize,
    p_end: usize,
    c_start: usize,
    c_end: usize,
}

/// Forwards remaining unmatched `pending` lines from an ignored revision to its
/// parent using hunk-range pass-through derived from `matched_runs`.
///
/// Returns `true` if lines were forwarded to `dest` (emptying `pending`).
/// Returns `false` when `parent_line_count == 0` or `pending` is empty.
pub(super) fn forward_ignored_hunks(
    pending: &mut PendingLines,
    matched_runs: &[(usize, usize, usize)],
    parent_line_count: usize,
    child_line_count: usize,
    dest: &mut PendingLines,
) -> bool {
    if pending.is_empty() || parent_line_count == 0 {
        return false;
    }

    let mut hunks: Vec<HunkRange> = Vec::new();
    let mut p_pos = 0usize;
    let mut c_pos = 0usize;
    for &(p_start, c_start, len) in matched_runs {
        if c_pos < c_start {
            hunks.push(HunkRange {
                p_start: p_pos,
                p_end: p_start,
                c_start: c_pos,
                c_end: c_start,
            });
        }
        p_pos = p_start.saturating_add(len);
        c_pos = c_start.saturating_add(len);
    }
    if c_pos < child_line_count {
        hunks.push(HunkRange {
            p_start: p_pos,
            p_end: parent_line_count,
            c_start: c_pos,
            c_end: child_line_count,
        });
    }

    pending.normalize();
    let prev_runs = std::mem::take(&mut pending.runs);
    let mut h_idx = 0usize;
    let max_p_line = parent_line_count.saturating_sub(1);

    for run in prev_runs {
        for offset in 0..run.len {
            let c_line = run.line_start.saturating_add(offset);
            let t_line = run.target_start.saturating_add(offset);
            while let Some(h) = hunks.get(h_idx) {
                if h.c_end <= c_line {
                    h_idx = h_idx.saturating_add(1);
                } else {
                    break;
                }
            }
            let p_line = if let Some(h) = hunks.get(h_idx)
                && c_line >= h.c_start
                && c_line < h.c_end
            {
                if h.p_end > h.p_start {
                    let hp_len = h.p_end.saturating_sub(h.p_start);
                    let rel = c_line
                        .saturating_sub(h.c_start)
                        .min(hp_len.saturating_sub(1));
                    h.p_start.saturating_add(rel).min(max_p_line)
                } else {
                    h.p_start.min(max_p_line)
                }
            } else {
                c_line.min(max_p_line)
            };
            dest.push_run(p_line, t_line, 1);
        }
    }

    true
}
