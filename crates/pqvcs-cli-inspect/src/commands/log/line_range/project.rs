//! Line-interval projection across Myers diffs and scoped unified hunk building.

use pqvcs_cli_engine::commands::apply_core::parser::{Hunk, HunkLine, HunkLineKind};
use pqvcs_cli_engine::commands::file_diff::{find_hunk_context, match_lines};
use pqvcs_cli_engine::wc::merge::split_lines;

/// 0-based half-open line interval `[start, end)` with `start < end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct LineInterval {
    pub(crate) start: usize,
    pub(crate) end: usize,
}

impl LineInterval {
    pub(crate) fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub(crate) fn is_empty(self) -> bool {
        self.start >= self.end
    }

    /// Converts to 1-based inclusive `(start_line, end_line)`.
    pub(crate) fn to_one_based(self) -> (usize, usize) {
        (self.start.saturating_add(1), self.end)
    }
}

/// One contiguous diff span between `old[old_start..old_end]` and `new[new_start..new_end]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LineChangeSpan {
    pub(crate) old_start: usize,
    pub(crate) old_end: usize,
    pub(crate) new_start: usize,
    pub(crate) new_end: usize,
}

/// Sorts, drops empty intervals, and merges overlapping or adjacent intervals.
pub(crate) fn normalize_intervals(intervals: &mut Vec<LineInterval>) {
    intervals.retain(|iv| !iv.is_empty());
    intervals.sort_unstable();
    let mut merged: Vec<LineInterval> = Vec::with_capacity(intervals.len());
    for iv in intervals.drain(..) {
        if let Some(last) = merged.last_mut()
            && iv.start <= last.end
        {
            last.end = last.end.max(iv.end);
            continue;
        }
        merged.push(iv);
    }
    *intervals = merged;
}

/// Clamps intervals to `0..line_count` and normalizes them.
pub(crate) fn clamp_intervals(intervals: &[LineInterval], line_count: usize) -> Vec<LineInterval> {
    let mut out: Vec<LineInterval> = intervals
        .iter()
        .filter_map(|iv| {
            let start = iv.start.min(line_count);
            let end = iv.end.min(line_count);
            (start < end).then_some(LineInterval::new(start, end))
        })
        .collect();
    normalize_intervals(&mut out);
    out
}

/// Computes Myers [`LineChangeSpan`]s between `old_lines` and `new_lines`.
pub(crate) fn compute_change_spans(
    old_lines: &[&[u8]],
    new_lines: &[&[u8]],
) -> Vec<LineChangeSpan> {
    let matches = match_lines(old_lines, new_lines);
    let mut spans = Vec::new();
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;

    for (m_old, m_new) in matches {
        if old_pos < m_old || new_pos < m_new {
            spans.push(LineChangeSpan {
                old_start: old_pos,
                old_end: m_old,
                new_start: new_pos,
                new_end: m_new,
            });
        }
        old_pos = m_old.saturating_add(1);
        new_pos = m_new.saturating_add(1);
    }
    if old_pos < old_lines.len() || new_pos < new_lines.len() {
        spans.push(LineChangeSpan {
            old_start: old_pos,
            old_end: old_lines.len(),
            new_start: new_pos,
            new_end: new_lines.len(),
        });
    }
    spans
}

/// Returns `true` when `span` overlaps `interval` in the child (`new`) file.
///
/// A pure deletion (`new_start == new_end`) overlaps `interval` only when it
/// falls strictly inside `(interval.start, interval.end)`.
pub(crate) fn span_overlaps_interval(span: LineChangeSpan, interval: LineInterval) -> bool {
    if span.new_start < span.new_end {
        span.new_start < interval.end && span.new_end > interval.start
    } else {
        span.old_start < span.old_end
            && interval.start < span.new_start
            && span.new_start < interval.end
    }
}

/// Outcome of projecting one child interval backward into a parent file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProjectedInterval {
    /// Original child interval (0-based half-open).
    pub(crate) new_interval: LineInterval,
    /// Projected parent interval (`None` when the interval became empty before creation).
    pub(crate) old_interval: Option<LineInterval>,
    /// Whether any change span overlapped `new_interval`.
    pub(crate) touched: bool,
}

/// Projects `interval` in the child (`new`) file backward to the parent (`old`)
/// file across `spans`.
pub(crate) fn project_interval(
    interval: LineInterval,
    spans: &[LineChangeSpan],
) -> ProjectedInterval {
    let touched = spans
        .iter()
        .any(|&span| span_overlaps_interval(span, interval));

    let old_start = map_new_start_to_old(interval.start, spans);
    let old_end = map_new_end_to_old(interval.end, spans);
    let old_interval = (old_start < old_end).then_some(LineInterval::new(old_start, old_end));

    ProjectedInterval {
        new_interval: interval,
        old_interval,
        touched,
    }
}

/// Maps a child interval start boundary `pos` to the corresponding parent index.
fn map_new_start_to_old(pos: usize, spans: &[LineChangeSpan]) -> usize {
    let mut old_cursor = 0usize;
    let mut new_cursor = 0usize;
    for &span in spans {
        if pos < span.new_start {
            return old_cursor.saturating_add(pos.saturating_sub(new_cursor));
        }
        if span.new_start <= pos && pos < span.new_end {
            return span.old_start;
        }
        old_cursor = span.old_end;
        new_cursor = span.new_end;
    }
    old_cursor.saturating_add(pos.saturating_sub(new_cursor))
}

/// Maps a child interval end boundary `pos` (exclusive) to the corresponding
/// parent index (exclusive).
fn map_new_end_to_old(pos: usize, spans: &[LineChangeSpan]) -> usize {
    let mut old_cursor = 0usize;
    let mut new_cursor = 0usize;
    for &span in spans {
        if pos <= span.new_start {
            return old_cursor.saturating_add(pos.saturating_sub(new_cursor));
        }
        if span.new_start < pos && pos <= span.new_end {
            return span.old_end;
        }
        old_cursor = span.old_end;
        new_cursor = span.new_end;
    }
    old_cursor.saturating_add(pos.saturating_sub(new_cursor))
}

/// Builds merged, non-overlapping structured unified diff [`Hunk`]s for the
/// subset of changes between `before` and `after` that overlap `intervals`.
pub(crate) fn build_scoped_hunks(
    before: &[u8],
    after: &[u8],
    intervals: &[LineInterval],
    context: usize,
) -> Vec<Hunk> {
    if intervals.is_empty() {
        return Vec::new();
    }
    let old_lines = split_lines(before);
    let new_lines = split_lines(after);

    // File creation: emit only the added lines inside each active interval so
    // tracing a small range does not dump the entire newly created file.
    if old_lines.is_empty() {
        return build_creation_hunks(&new_lines, intervals);
    }

    let spans = compute_change_spans(&old_lines, &new_lines);
    let overlapping: Vec<LineChangeSpan> = spans
        .into_iter()
        .filter(|&span| intervals.iter().any(|&iv| span_overlaps_interval(span, iv)))
        .collect();
    if overlapping.is_empty() {
        return Vec::new();
    }

    build_hunks_from_spans(&old_lines, &new_lines, &overlapping, context)
}

fn build_creation_hunks(new_lines: &[&[u8]], intervals: &[LineInterval]) -> Vec<Hunk> {
    let mut normalized = intervals.to_vec();
    normalize_intervals(&mut normalized);
    let mut hunks = Vec::with_capacity(normalized.len());
    for iv in normalized {
        let start = iv.start.min(new_lines.len());
        let end = iv.end.min(new_lines.len());
        if start >= end {
            continue;
        }
        let mut lines = Vec::with_capacity(end.saturating_sub(start));
        for ni in start..end {
            if let Some(raw) = new_lines.get(ni) {
                lines.push(raw_line_to_hunk_line(HunkLineKind::Add, raw));
            }
        }
        let new_start = start.saturating_add(1);
        let new_count = lines.len();
        let header = format!("@@ -0,0 +{new_start},{new_count} @@");
        hunks.push(Hunk {
            header,
            old_start: 0,
            old_count: 0,
            new_start,
            new_count,
            lines,
        });
    }
    hunks
}

fn build_hunks_from_spans(
    old_lines: &[&[u8]],
    new_lines: &[&[u8]],
    spans: &[LineChangeSpan],
    context: usize,
) -> Vec<Hunk> {
    let merge_gap = context.saturating_mul(2);
    let mut result = Vec::new();
    let mut g_start = 0usize;

    while let Some(&first) = spans.get(g_start) {
        let mut g_end = g_start.saturating_add(1);
        while let (Some(&prev), Some(&next)) =
            (spans.get(g_end.saturating_sub(1)), spans.get(g_end))
        {
            if next.old_start.saturating_sub(prev.old_end) <= merge_gap
                && next.new_start.saturating_sub(prev.new_end) <= merge_gap
            {
                g_end = g_end.saturating_add(1);
            } else {
                break;
            }
        }
        let Some(&last) = spans.get(g_end.saturating_sub(1)) else {
            break;
        };

        let lead = first.old_start.min(first.new_start).min(context);
        let old_tail_avail = old_lines.len().saturating_sub(last.old_end);
        let new_tail_avail = new_lines.len().saturating_sub(last.new_end);
        let trail = old_tail_avail.min(new_tail_avail).min(context);

        let win_old_start = first.old_start.saturating_sub(lead);
        let win_old_end = last.old_end.saturating_add(trail);
        let win_new_start = first.new_start.saturating_sub(lead);
        let win_new_end = last.new_end.saturating_add(trail);

        let old_count = win_old_end.saturating_sub(win_old_start);
        let new_count = win_new_end.saturating_sub(win_new_start);
        let first_old = (old_count > 0).then_some(win_old_start);
        let old_start = first_old.map_or(0, |oi| oi.saturating_add(1));
        let new_start = if new_count > 0 {
            win_new_start.saturating_add(1)
        } else {
            0
        };

        let header = if let Some(ctx_line) = find_hunk_context(old_lines, first_old) {
            format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@ {ctx_line}")
        } else {
            format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@")
        };

        let mut lines = Vec::new();
        let mut old_cursor = win_old_start;
        for &span in spans.get(g_start..g_end).unwrap_or(&[]) {
            for oi in old_cursor..span.old_start {
                if let Some(raw) = old_lines.get(oi) {
                    lines.push(raw_line_to_hunk_line(HunkLineKind::Context, raw));
                }
            }
            for oi in span.old_start..span.old_end {
                if let Some(raw) = old_lines.get(oi) {
                    lines.push(raw_line_to_hunk_line(HunkLineKind::Delete, raw));
                }
            }
            for ni in span.new_start..span.new_end {
                if let Some(raw) = new_lines.get(ni) {
                    lines.push(raw_line_to_hunk_line(HunkLineKind::Add, raw));
                }
            }
            old_cursor = span.old_end;
        }
        for oi in old_cursor..win_old_end {
            if let Some(raw) = old_lines.get(oi) {
                lines.push(raw_line_to_hunk_line(HunkLineKind::Context, raw));
            }
        }

        result.push(Hunk {
            header,
            old_start,
            old_count,
            new_start,
            new_count,
            lines,
        });
        g_start = g_end;
    }

    result
}

fn raw_line_to_hunk_line(kind: HunkLineKind, raw: &[u8]) -> HunkLine {
    if let Some(stripped) = raw.strip_suffix(b"\n") {
        HunkLine {
            kind,
            content: stripped.to_vec(),
            has_newline: true,
        }
    } else {
        HunkLine {
            kind,
            content: raw.to_vec(),
            has_newline: false,
        }
    }
}
