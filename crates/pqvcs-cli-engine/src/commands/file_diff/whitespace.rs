//! Whitespace normalization and blank-line classification shared between
//! `file_diff` and `file_blame`.

/// Controls how horizontal and inline whitespace differences are treated when
/// comparing text lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WhitespaceMode {
    /// Compare lines byte-for-byte without whitespace normalization.
    #[default]
    Exact,
    /// Ignore changes in the amount of horizontal whitespace and trailing
    /// whitespace, while still flagging whitespace inserted where none existed.
    IgnoreSpaceChange,
    /// Ignore all ASCII whitespace when comparing lines.
    IgnoreAllSpace,
}

/// Combined whitespace and blank-line comparison options for text diffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WhitespaceOptions {
    /// How horizontal and inline whitespace differences are compared.
    pub mode: WhitespaceMode,
    /// Whether to suppress change spans whose deleted and added lines are all blank.
    pub ignore_blank_lines: bool,
}

impl WhitespaceOptions {
    /// Returns `true` when any whitespace normalization or blank-line filtering
    /// is enabled.
    pub const fn is_active(self) -> bool {
        !matches!(self.mode, WhitespaceMode::Exact) || self.ignore_blank_lines
    }
}

/// Strips all ASCII whitespace bytes from `line` (used for `-w` /
/// `--ignore-all-space` in both diff and blame).
pub(crate) fn strip_all_space(line: &[u8]) -> Vec<u8> {
    line.iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect()
}

/// Normalizes `line` for `-b` / `--ignore-space-change`:
/// - Trailing ASCII whitespace (including `\r` and `\n`) is removed.
/// - Every remaining contiguous run of ASCII whitespace is collapsed to a
///   single `b' '` byte, preserving whether whitespace existed at all.
pub(crate) fn normalize_space_change(line: &[u8]) -> Vec<u8> {
    let end = line
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |pos| pos.saturating_add(1));
    let trimmed = line.get(..end).unwrap_or(&[]);
    let mut out = Vec::with_capacity(trimmed.len());
    let mut in_space = false;
    for &b in trimmed {
        if b.is_ascii_whitespace() {
            if !in_space {
                out.push(b' ');
                in_space = true;
            }
        } else {
            out.push(b);
            in_space = false;
        }
    }
    out
}

/// Normalizes `line` according to `mode` for Myers line matching.
pub(crate) fn normalize_line(line: &[u8], mode: WhitespaceMode) -> Vec<u8> {
    match mode {
        WhitespaceMode::Exact => line.to_vec(),
        WhitespaceMode::IgnoreSpaceChange => normalize_space_change(line),
        WhitespaceMode::IgnoreAllSpace => strip_all_space(line),
    }
}

/// Returns `true` when `line` is considered blank under `mode`.
///
/// Under [`WhitespaceMode::Exact`], only empty lines (`""`, `"\n"`, `"\r\n"`)
/// are blank; under whitespace-ignoring modes, lines containing only ASCII
/// whitespace are also blank.
pub(crate) fn is_blank_line(line: &[u8], mode: WhitespaceMode) -> bool {
    match mode {
        WhitespaceMode::Exact => line.iter().all(|&b| b == b'\r' || b == b'\n'),
        WhitespaceMode::IgnoreSpaceChange | WhitespaceMode::IgnoreAllSpace => {
            line.iter().all(u8::is_ascii_whitespace)
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ChangeSpan {
    pub(super) old_start: usize,
    pub(super) old_end: usize,
    pub(super) new_start: usize,
    pub(super) new_end: usize,
    pub(super) raw_idx: usize,
    pub(super) prev_eq: usize,
    pub(super) next_eq: usize,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct HunkWindow {
    pub(super) change_start: usize,
    pub(super) change_end: usize,
    pub(super) old_start_idx: usize,
    pub(super) old_end_idx: usize,
    pub(super) new_start_idx: usize,
    pub(super) new_end_idx: usize,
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

fn collect_match_runs(
    trimmed: &super::TrimmedDiff<'_>,
    mode: WhitespaceMode,
) -> Vec<(usize, usize, usize)> {
    if mode == WhitespaceMode::Exact {
        let mut runs = Vec::new();
        crate::wc::myers::collect_matches(
            &trimmed.mid_old_lines,
            0,
            trimmed.mid_old_lines.len(),
            &trimmed.mid_new_lines,
            0,
            trimmed.mid_new_lines.len(),
            &mut runs,
        );
        return runs;
    }

    let old_norm: Vec<Vec<u8>> = trimmed
        .mid_old_lines
        .iter()
        .map(|line| normalize_line(line, mode))
        .collect();
    let new_norm: Vec<Vec<u8>> = trimmed
        .mid_new_lines
        .iter()
        .map(|line| normalize_line(line, mode))
        .collect();
    let old_slices: Vec<&[u8]> = old_norm.iter().map(Vec::as_slice).collect();
    let new_slices: Vec<&[u8]> = new_norm.iter().map(Vec::as_slice).collect();

    let prefix_lines = old_slices
        .iter()
        .zip(new_slices.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let old_rem_len = old_slices.len().saturating_sub(prefix_lines);
    let new_rem_len = new_slices.len().saturating_sub(prefix_lines);
    let suffix_lines = old_slices
        .get(prefix_lines..)
        .unwrap_or(&[])
        .iter()
        .rev()
        .zip(new_slices.get(prefix_lines..).unwrap_or(&[]).iter().rev())
        .take_while(|(a, b)| a == b)
        .count()
        .min(old_rem_len.min(new_rem_len));

    let old_mid_end = old_slices.len().saturating_sub(suffix_lines);
    let new_mid_end = new_slices.len().saturating_sub(suffix_lines);

    let mut runs = Vec::new();
    if prefix_lines > 0 {
        runs.push((0, 0, prefix_lines));
    }
    if prefix_lines < old_mid_end && prefix_lines < new_mid_end {
        let mut mid_runs = Vec::new();
        crate::wc::myers::collect_matches(
            &old_slices,
            prefix_lines,
            old_mid_end,
            &new_slices,
            prefix_lines,
            new_mid_end,
            &mut mid_runs,
        );
        for (oa, nb, len) in mid_runs {
            push_match_run(&mut runs, oa, nb, len);
        }
    }
    if suffix_lines > 0 {
        push_match_run(&mut runs, old_mid_end, new_mid_end, suffix_lines);
    }
    runs
}

/// Computes change spans directly from `(a_start, b_start, len)` runs returned
/// by Myers matching, plus total `(insertions, deletions)`.
pub(super) fn collect_change_spans(
    trimmed: &super::TrimmedDiff<'_>,
    whitespace: WhitespaceOptions,
) -> (Vec<ChangeSpan>, usize, usize) {
    let runs = collect_match_runs(trimmed, whitespace.mode);

    let base = trimmed.prefix_line_count;
    let mut raw_changes = Vec::new();
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;

    for (m_old, m_new, len) in runs {
        if old_pos < m_old || new_pos < m_new {
            let raw_idx = raw_changes.len();
            raw_changes.push(ChangeSpan {
                old_start: base.saturating_add(old_pos),
                old_end: base.saturating_add(m_old),
                new_start: base.saturating_add(new_pos),
                new_end: base.saturating_add(m_new),
                raw_idx,
                prev_eq: 0,
                next_eq: 0,
            });
        }
        old_pos = m_old.saturating_add(len);
        new_pos = m_new.saturating_add(len);
    }

    let mid_old_len = trimmed.mid_old_lines.len();
    let mid_new_len = trimmed.mid_new_lines.len();
    if old_pos < mid_old_len || new_pos < mid_new_len {
        let raw_idx = raw_changes.len();
        raw_changes.push(ChangeSpan {
            old_start: base.saturating_add(old_pos),
            old_end: base.saturating_add(mid_old_len),
            new_start: base.saturating_add(new_pos),
            new_end: base.saturating_add(mid_new_len),
            raw_idx,
            prev_eq: 0,
            next_eq: 0,
        });
    }

    let mid_old_end = base.saturating_add(mid_old_len);
    let raw_len = raw_changes.len();
    for idx in 0..raw_len {
        let prev_end = idx
            .checked_sub(1)
            .and_then(|p| raw_changes.get(p))
            .map_or(0, |span| span.old_end);
        let next_start = raw_changes
            .get(idx.saturating_add(1))
            .map(|span| span.old_start);
        if let Some(span) = raw_changes.get_mut(idx) {
            span.prev_eq = span.old_start.saturating_sub(prev_end);
            span.next_eq = match next_start {
                Some(ns) => ns.saturating_sub(span.old_end),
                None => mid_old_end
                    .saturating_sub(span.old_end)
                    .saturating_add(trimmed.suffix_ctx_lines.len()),
            };
        }
    }

    let changes = if whitespace.ignore_blank_lines {
        raw_changes
            .into_iter()
            .filter(|span| {
                let all_old_blank = (span.old_start..span.old_end).all(|oi| {
                    trimmed
                        .old_line(oi)
                        .is_some_and(|line| is_blank_line(line, whitespace.mode))
                });
                let all_new_blank = (span.new_start..span.new_end).all(|ni| {
                    trimmed
                        .new_line(ni)
                        .is_some_and(|line| is_blank_line(line, whitespace.mode))
                });
                !(all_old_blank && all_new_blank)
            })
            .collect()
    } else {
        raw_changes
    };

    let mut insertions = 0usize;
    let mut deletions = 0usize;
    for span in &changes {
        deletions = deletions.saturating_add(span.old_end.saturating_sub(span.old_start));
        insertions = insertions.saturating_add(span.new_end.saturating_sub(span.new_start));
    }

    (changes, insertions, deletions)
}

/// Groups [`ChangeSpan`]s into unified diff hunk windows separated by more than
/// `2 * context` unchanged lines (without merging across filtered blank spans).
pub(super) fn build_hunk_windows(changes: &[ChangeSpan], context: usize) -> Vec<HunkWindow> {
    if changes.is_empty() {
        return Vec::new();
    }
    let merge_gap = context.saturating_mul(2);
    let mut windows = Vec::new();
    let mut g_start = 0usize;

    while let Some(&first) = changes.get(g_start) {
        let mut g_end = g_start.saturating_add(1);
        while let (Some(&prev), Some(&next)) =
            (changes.get(g_end.saturating_sub(1)), changes.get(g_end))
        {
            if next.raw_idx == prev.raw_idx.saturating_add(1)
                && next.old_start.saturating_sub(prev.old_end) <= merge_gap
            {
                g_end = g_end.saturating_add(1);
            } else {
                break;
            }
        }
        let Some(&last) = changes.get(g_end.saturating_sub(1)) else {
            break;
        };

        let lead = first.prev_eq.min(context);
        let trail = last.next_eq.min(context);

        windows.push(HunkWindow {
            change_start: g_start,
            change_end: g_end,
            old_start_idx: first.old_start.saturating_sub(lead),
            old_end_idx: last.old_end.saturating_add(trail),
            new_start_idx: first.new_start.saturating_sub(lead),
            new_end_idx: last.new_end.saturating_add(trail),
        });
        g_start = g_end;
    }

    windows
}
