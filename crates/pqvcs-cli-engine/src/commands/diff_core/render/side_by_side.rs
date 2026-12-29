//! Two-column side-by-side patch renderer with bounded intraline emphasis,
//! Unicode display-width clipping/padding, and narrow-terminal fallback.

use std::fmt::Write as _;

use super::{
    render_patches_styled_with_options, split_patch_lines, strip_single_trailing_cr,
    tokenize_intraline, PatchLine, PatchRenderMode, PatchRenderOptions, SideBySideOverflow,
    MAX_INTRALINE_LINE_BYTES, MAX_INTRALINE_RUN_LINES, MIN_SIDE_BY_SIDE_WIDTH,
};
use crate::commands::diff_core::FileDiff;
use crate::display::{display_width, escape, escape_preserving_tabs};
use crate::term::Style;
use crate::wc::myers::collect_matches;
use pqvcs_cli_core::display::{truncate_display_width, wrap_display_width};

/// Fixed tab-stop interval used when expanding horizontal tabs in side-by-side panes.
const TAB_WIDTH: usize = 4;
/// Minimum width of each line-number gutter column.
const MIN_GUTTER_WIDTH: usize = 3;
/// Center column divider when the right pane has content.
const DIVIDER: &str = " | ";
/// Center column divider when the right pane is empty (avoids trailing whitespace).
const DIVIDER_EMPTY_RIGHT: &str = " |";
/// Terminal column width of `DIVIDER`.
const DIVIDER_WIDTH: usize = 3;
/// Minimum usable text columns per pane before falling back to unified layout.
const MIN_PANE_CONTENT_WIDTH: usize = 8;
/// Visible single-column overflow indicator appended when `SideBySideOverflow::Truncate` clips a line.
const OVERFLOW_MARKER: &str = "…";

/// `(start_byte, end_byte, is_emphasized)` slice range within a line body.
type IntralineRange = (usize, usize, bool);

struct SideLine<'a> {
    lineno: usize,
    body: String,
    trailing_markers: Vec<&'a str>,
}

#[derive(Clone, Copy)]
struct PaneGeometry {
    gutter: usize,
    content_width: usize,
}

impl PaneGeometry {
    fn from_width_and_gutter(width: usize, gutter: usize) -> Option<Self> {
        if width < MIN_SIDE_BY_SIDE_WIDTH {
            return None;
        }
        let pane_width = width.saturating_sub(DIVIDER_WIDTH).checked_div(2)?;
        let overhead = gutter.saturating_add(2);
        let content_width = pane_width.saturating_sub(overhead);
        if content_width < MIN_PANE_CONTENT_WIDTH {
            return None;
        }
        Some(Self {
            gutter,
            content_width,
        })
    }

    fn total_pane_width(self) -> usize {
        self.gutter
            .saturating_add(2)
            .saturating_add(self.content_width)
    }
}

/// Renders `diffs` in a two-column side-by-side layout targeting `width` columns.
///
/// Always sanitizes hunk bodies as [`PatchRenderMode::TerminalSanitized`].
/// Falls back cleanly to single-column unified rendering when `width` is below
/// [`MIN_SIDE_BY_SIDE_WIDTH`] or when line-number gutters leave fewer than
/// [`MIN_PANE_CONTENT_WIDTH`] columns per pane.
pub(super) fn render_patches_side_by_side(
    out: &mut String,
    diffs: &[FileDiff],
    style: Style,
    width: usize,
    overflow: SideBySideOverflow,
    syntax: bool,
) {
    if width < MIN_SIDE_BY_SIDE_WIDTH {
        render_patches_styled_with_options(
            out,
            diffs,
            style,
            PatchRenderOptions {
                word_diff: false,
                syntax,
                mode: PatchRenderMode::TerminalSanitized,
            },
        );
        return;
    }

    for entry in diffs {
        let Some(patch) = &entry.patch else {
            continue;
        };
        let gutter = compute_gutter_width(patch);
        let Some(geom) = PaneGeometry::from_width_and_gutter(width, gutter) else {
            render_patches_styled_with_options(
                out,
                std::slice::from_ref(entry),
                style,
                PatchRenderOptions {
                    word_diff: false,
                    syntax,
                    mode: PatchRenderMode::TerminalSanitized,
                },
            );
            continue;
        };
        render_single_patch_side_by_side(out, patch, style, geom, overflow);
    }
}

fn render_single_patch_side_by_side(
    out: &mut String,
    patch: &str,
    style: Style,
    geom: PaneGeometry,
    overflow: SideBySideOverflow,
) {
    let mut in_hunk = false;
    let mut old_lineno = 1usize;
    let mut new_lineno = 1usize;
    let mut deleted: Vec<SideLine<'_>> = Vec::new();
    let mut added: Vec<SideLine<'_>> = Vec::new();

    for PatchLine {
        text: line,
        has_newline,
    } in split_patch_lines(patch)
    {
        if !in_hunk {
            if line.starts_with("@@ ") {
                in_hunk = true;
                if let Some((os, _, ns, _)) = parse_hunk_ranges(line) {
                    old_lineno = os;
                    new_lineno = ns;
                }
                let _ = writeln!(
                    out,
                    "{}",
                    style.branch_badge(&escape_preserving_tabs(line.as_bytes()))
                );
            } else {
                render_header_line(out, line, style);
            }
        } else if line.starts_with("@@ ") {
            flush_side_run(out, &mut deleted, &mut added, style, geom, overflow);
            if let Some((os, _, ns, _)) = parse_hunk_ranges(line) {
                old_lineno = os;
                new_lineno = ns;
            }
            let _ = writeln!(
                out,
                "{}",
                style.branch_badge(&escape_preserving_tabs(line.as_bytes()))
            );
        } else if line.starts_with("\\ ") {
            if let Some(last) = added.last_mut() {
                last.trailing_markers.push(line);
            } else if let Some(last) = deleted.last_mut() {
                last.trailing_markers.push(line);
            } else {
                let sanitized = expand_tabs(&escape_preserving_tabs(line.as_bytes()));
                render_marker_row(
                    out,
                    Some(&sanitized),
                    Some(&sanitized),
                    style,
                    geom,
                    overflow,
                );
            }
        } else if let Some(rest) = line.strip_prefix('-') {
            if !added.is_empty() {
                flush_side_run(out, &mut deleted, &mut added, style, geom, overflow);
            }
            let body = strip_single_trailing_cr(rest, has_newline);
            deleted.push(SideLine {
                lineno: old_lineno,
                body: expand_tabs(&escape_preserving_tabs(body.as_bytes())),
                trailing_markers: Vec::new(),
            });
            old_lineno = old_lineno.saturating_add(1);
        } else if let Some(rest) = line.strip_prefix('+') {
            let body = strip_single_trailing_cr(rest, has_newline);
            added.push(SideLine {
                lineno: new_lineno,
                body: expand_tabs(&escape_preserving_tabs(body.as_bytes())),
                trailing_markers: Vec::new(),
            });
            new_lineno = new_lineno.saturating_add(1);
        } else if let Some(rest) = line.strip_prefix(' ') {
            flush_side_run(out, &mut deleted, &mut added, style, geom, overflow);
            let body = strip_single_trailing_cr(rest, has_newline);
            let body = expand_tabs(&escape_preserving_tabs(body.as_bytes()));
            render_context_row(out, old_lineno, new_lineno, &body, style, geom, overflow);
            old_lineno = old_lineno.saturating_add(1);
            new_lineno = new_lineno.saturating_add(1);
        } else {
            flush_side_run(out, &mut deleted, &mut added, style, geom, overflow);
            let _ = writeln!(out, "{}", escape(line.as_bytes()));
        }
    }
    flush_side_run(out, &mut deleted, &mut added, style, geom, overflow);
}

fn render_header_line(out: &mut String, line: &str, style: Style) {
    if line.starts_with("diff --ord ") || line.starts_with("--- ") || line.starts_with("+++ ") {
        let _ = writeln!(out, "{}", style.header(line));
    } else if line.starts_with("new file mode ")
        || line.starts_with("deleted file mode ")
        || line.starts_with("old mode ")
        || line.starts_with("new mode ")
        || line.starts_with("Binary files ")
        || line.starts_with("similarity index ")
    {
        let _ = writeln!(out, "{}", style.dim(line));
    } else if line.starts_with("rename from ")
        || line.starts_with("rename to ")
        || line.starts_with("copy from ")
        || line.starts_with("copy to ")
        || line.starts_with("symlink ")
        || line.starts_with("type changed: ")
        || line.starts_with("old symlink target: ")
        || line.starts_with("new symlink target: ")
    {
        let _ = writeln!(out, "{}", style.kind_changed(line));
    } else if line.starts_with("conflict entry: ") {
        let _ = writeln!(out, "{}", style.conflict(line));
    } else {
        let _ = writeln!(out, "{}", escape(line.as_bytes()));
    }
}

fn flush_side_run(
    out: &mut String,
    deleted: &mut Vec<SideLine<'_>>,
    added: &mut Vec<SideLine<'_>>,
    style: Style,
    geom: PaneGeometry,
    overflow: SideBySideOverflow,
) {
    if deleted.is_empty() && added.is_empty() {
        return;
    }

    let intraline_run_ok = style.is_enabled()
        && !deleted.is_empty()
        && !added.is_empty()
        && deleted.len() <= MAX_INTRALINE_RUN_LINES
        && added.len() <= MAX_INTRALINE_RUN_LINES;

    let rows = deleted.len().max(added.len());
    for idx in 0..rows {
        let left = deleted.get(idx);
        let right = added.get(idx);
        match (left, right) {
            (Some(old_line), Some(new_line)) => {
                if intraline_run_ok
                    && old_line.body.len() <= MAX_INTRALINE_LINE_BYTES
                    && new_line.body.len() <= MAX_INTRALINE_LINE_BYTES
                {
                    let (old_ranges, new_ranges) =
                        compute_intraline_ranges(&old_line.body, &new_line.body);
                    render_modified_pair_row(
                        out,
                        old_line,
                        new_line,
                        Some(&old_ranges),
                        Some(&new_ranges),
                        style,
                        geom,
                        overflow,
                    );
                } else {
                    render_modified_pair_row(
                        out, old_line, new_line, None, None, style, geom, overflow,
                    );
                }
            }
            (Some(old_line), None) => {
                render_delete_only_row(out, old_line, style, geom, overflow);
            }
            (None, Some(new_line)) => {
                render_add_only_row(out, new_line, style, geom, overflow);
            }
            (None, None) => {}
        }

        let left_markers = left.map(|l| l.trailing_markers.as_slice()).unwrap_or(&[]);
        let right_markers = right.map(|r| r.trailing_markers.as_slice()).unwrap_or(&[]);
        let marker_rows = left_markers.len().max(right_markers.len());
        for m_idx in 0..marker_rows {
            let lm = left_markers
                .get(m_idx)
                .map(|m| expand_tabs(&escape_preserving_tabs(m.as_bytes())));
            let rm = right_markers
                .get(m_idx)
                .map(|m| expand_tabs(&escape_preserving_tabs(m.as_bytes())));
            render_marker_row(out, lm.as_deref(), rm.as_deref(), style, geom, overflow);
        }
    }

    deleted.clear();
    added.clear();
}

/// Truncates `text` to fit within `content_width` columns, reserving 1 column
/// for [`OVERFLOW_MARKER`] whenever characters are dropped.
///
/// Returns `(slice, total_display_width_including_marker, was_truncated)`.
fn truncate_with_overflow(text: &str, content_width: usize) -> (&str, usize, bool) {
    let full_width = display_width(text);
    if full_width <= content_width {
        return (text, full_width, false);
    }
    let (clipped, clipped_w) = truncate_display_width(text, content_width.saturating_sub(1));
    (clipped, clipped_w.saturating_add(1), true)
}

/// Wraps `text` into `(chunk, display_width, byte_start, byte_end)` tuples.
fn wrap_with_offsets(text: &str, content_width: usize) -> Vec<(&str, usize, usize, usize)> {
    let chunks = wrap_display_width(text, content_width);
    let mut out = Vec::with_capacity(chunks.len());
    let mut offset = 0usize;
    for (chunk, width) in chunks {
        let end = offset.saturating_add(chunk.len());
        out.push((chunk, width, offset, end));
        offset = end;
    }
    out
}

fn render_context_row(
    out: &mut String,
    old_lineno: usize,
    new_lineno: usize,
    body: &str,
    style: Style,
    geom: PaneGeometry,
    overflow: SideBySideOverflow,
) {
    match overflow {
        SideBySideOverflow::Wrap => {
            for (row_idx, (chunk, chunk_w)) in wrap_display_width(body, geom.content_width)
                .into_iter()
                .enumerate()
            {
                if row_idx == 0 {
                    push_lineno(out, old_lineno, geom.gutter, style);
                    out.push_str("  ");
                } else {
                    push_spaces(out, geom.gutter.saturating_add(2));
                }
                out.push_str(chunk);
                push_spaces(out, geom.content_width.saturating_sub(chunk_w));
                out.push_str(&style.dim(DIVIDER));
                if row_idx == 0 {
                    push_lineno(out, new_lineno, geom.gutter, style);
                    out.push_str("  ");
                } else {
                    push_spaces(out, geom.gutter.saturating_add(2));
                }
                out.push_str(chunk);
                out.push('\n');
            }
        }
        SideBySideOverflow::Truncate => {
            push_lineno(out, old_lineno, geom.gutter, style);
            out.push_str("  ");
            let (clipped, total_w, truncated) = truncate_with_overflow(body, geom.content_width);
            out.push_str(clipped);
            if truncated {
                out.push_str(&style.dim(OVERFLOW_MARKER));
            }
            push_spaces(out, geom.content_width.saturating_sub(total_w));
            out.push_str(&style.dim(DIVIDER));
            push_lineno(out, new_lineno, geom.gutter, style);
            out.push_str("  ");
            out.push_str(clipped);
            if truncated {
                out.push_str(&style.dim(OVERFLOW_MARKER));
            }
            out.push('\n');
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_modified_pair_row(
    out: &mut String,
    old_line: &SideLine<'_>,
    new_line: &SideLine<'_>,
    old_ranges: Option<&[IntralineRange]>,
    new_ranges: Option<&[IntralineRange]>,
    style: Style,
    geom: PaneGeometry,
    overflow: SideBySideOverflow,
) {
    match overflow {
        SideBySideOverflow::Wrap => {
            let left_chunks = wrap_with_offsets(&old_line.body, geom.content_width);
            let right_chunks = wrap_with_offsets(&new_line.body, geom.content_width);
            let rows = left_chunks.len().max(right_chunks.len());
            for row_idx in 0..rows {
                if let Some(&(chunk, chunk_w, b_start, b_end)) = left_chunks.get(row_idx) {
                    if row_idx == 0 {
                        push_lineno(out, old_line.lineno, geom.gutter, style);
                        out.push(' ');
                        out.push_str(&style.deleted("-"));
                    } else {
                        push_spaces(out, geom.gutter.saturating_add(2));
                    }
                    render_pane_content(
                        out,
                        chunk,
                        chunk_w,
                        b_start,
                        b_end,
                        false,
                        old_ranges,
                        geom.content_width,
                        true,
                        style,
                        |s| style.deleted(s),
                        |s| style.deleted_emphasis(s),
                    );
                } else {
                    push_spaces(out, geom.total_pane_width());
                }

                if let Some(&(chunk, chunk_w, b_start, b_end)) = right_chunks.get(row_idx) {
                    out.push_str(&style.dim(DIVIDER));
                    if row_idx == 0 {
                        push_lineno(out, new_line.lineno, geom.gutter, style);
                        out.push(' ');
                        out.push_str(&style.added("+"));
                    } else {
                        push_spaces(out, geom.gutter.saturating_add(2));
                    }
                    render_pane_content(
                        out,
                        chunk,
                        chunk_w,
                        b_start,
                        b_end,
                        false,
                        new_ranges,
                        geom.content_width,
                        false,
                        style,
                        |s| style.added(s),
                        |s| style.added_emphasis(s),
                    );
                } else {
                    out.push_str(&style.dim(DIVIDER_EMPTY_RIGHT));
                }
                out.push('\n');
            }
        }
        SideBySideOverflow::Truncate => {
            let (left_clip, left_w, left_trunc) =
                truncate_with_overflow(&old_line.body, geom.content_width);
            let (right_clip, right_w, right_trunc) =
                truncate_with_overflow(&new_line.body, geom.content_width);
            push_lineno(out, old_line.lineno, geom.gutter, style);
            out.push(' ');
            out.push_str(&style.deleted("-"));
            render_pane_content(
                out,
                left_clip,
                left_w,
                0,
                left_clip.len(),
                left_trunc,
                old_ranges,
                geom.content_width,
                true,
                style,
                |s| style.deleted(s),
                |s| style.deleted_emphasis(s),
            );
            out.push_str(&style.dim(DIVIDER));
            push_lineno(out, new_line.lineno, geom.gutter, style);
            out.push(' ');
            out.push_str(&style.added("+"));
            render_pane_content(
                out,
                right_clip,
                right_w,
                0,
                right_clip.len(),
                right_trunc,
                new_ranges,
                geom.content_width,
                false,
                style,
                |s| style.added(s),
                |s| style.added_emphasis(s),
            );
            out.push('\n');
        }
    }
}

fn render_delete_only_row(
    out: &mut String,
    old_line: &SideLine<'_>,
    style: Style,
    geom: PaneGeometry,
    overflow: SideBySideOverflow,
) {
    match overflow {
        SideBySideOverflow::Wrap => {
            for (row_idx, (chunk, chunk_w, b_start, b_end)) in
                wrap_with_offsets(&old_line.body, geom.content_width)
                    .into_iter()
                    .enumerate()
            {
                if row_idx == 0 {
                    push_lineno(out, old_line.lineno, geom.gutter, style);
                    out.push(' ');
                    out.push_str(&style.deleted("-"));
                } else {
                    push_spaces(out, geom.gutter.saturating_add(2));
                }
                render_pane_content(
                    out,
                    chunk,
                    chunk_w,
                    b_start,
                    b_end,
                    false,
                    None,
                    geom.content_width,
                    true,
                    style,
                    |s| style.deleted(s),
                    |s| style.deleted_emphasis(s),
                );
                out.push_str(&style.dim(DIVIDER_EMPTY_RIGHT));
                out.push('\n');
            }
        }
        SideBySideOverflow::Truncate => {
            let (clipped, total_w, truncated) =
                truncate_with_overflow(&old_line.body, geom.content_width);
            push_lineno(out, old_line.lineno, geom.gutter, style);
            out.push(' ');
            out.push_str(&style.deleted("-"));
            render_pane_content(
                out,
                clipped,
                total_w,
                0,
                clipped.len(),
                truncated,
                None,
                geom.content_width,
                true,
                style,
                |s| style.deleted(s),
                |s| style.deleted_emphasis(s),
            );
            out.push_str(&style.dim(DIVIDER_EMPTY_RIGHT));
            out.push('\n');
        }
    }
}

fn render_add_only_row(
    out: &mut String,
    new_line: &SideLine<'_>,
    style: Style,
    geom: PaneGeometry,
    overflow: SideBySideOverflow,
) {
    match overflow {
        SideBySideOverflow::Wrap => {
            for (row_idx, (chunk, chunk_w, b_start, b_end)) in
                wrap_with_offsets(&new_line.body, geom.content_width)
                    .into_iter()
                    .enumerate()
            {
                push_spaces(out, geom.total_pane_width());
                out.push_str(&style.dim(DIVIDER));
                if row_idx == 0 {
                    push_lineno(out, new_line.lineno, geom.gutter, style);
                    out.push(' ');
                    out.push_str(&style.added("+"));
                } else {
                    push_spaces(out, geom.gutter.saturating_add(2));
                }
                render_pane_content(
                    out,
                    chunk,
                    chunk_w,
                    b_start,
                    b_end,
                    false,
                    None,
                    geom.content_width,
                    false,
                    style,
                    |s| style.added(s),
                    |s| style.added_emphasis(s),
                );
                out.push('\n');
            }
        }
        SideBySideOverflow::Truncate => {
            let (clipped, total_w, truncated) =
                truncate_with_overflow(&new_line.body, geom.content_width);
            push_spaces(out, geom.total_pane_width());
            out.push_str(&style.dim(DIVIDER));
            push_lineno(out, new_line.lineno, geom.gutter, style);
            out.push(' ');
            out.push_str(&style.added("+"));
            render_pane_content(
                out,
                clipped,
                total_w,
                0,
                clipped.len(),
                truncated,
                None,
                geom.content_width,
                false,
                style,
                |s| style.added(s),
                |s| style.added_emphasis(s),
            );
            out.push('\n');
        }
    }
}

fn render_marker_row(
    out: &mut String,
    left_marker: Option<&str>,
    right_marker: Option<&str>,
    style: Style,
    geom: PaneGeometry,
    overflow: SideBySideOverflow,
) {
    match overflow {
        SideBySideOverflow::Wrap => {
            let left_chunks = left_marker.map(|m| wrap_display_width(m, geom.content_width));
            let right_chunks = right_marker.map(|m| wrap_display_width(m, geom.content_width));
            let rows = left_chunks
                .as_ref()
                .map_or(0, Vec::len)
                .max(right_chunks.as_ref().map_or(0, Vec::len));
            for row_idx in 0..rows {
                if let Some((chunk, chunk_w)) = left_chunks
                    .as_ref()
                    .and_then(|chunks| chunks.get(row_idx).copied())
                {
                    push_spaces(out, geom.gutter.saturating_add(2));
                    out.push_str(&style.dim(chunk));
                    push_spaces(out, geom.content_width.saturating_sub(chunk_w));
                } else {
                    push_spaces(out, geom.total_pane_width());
                }
                if let Some((chunk, _)) = right_chunks
                    .as_ref()
                    .and_then(|chunks| chunks.get(row_idx).copied())
                {
                    out.push_str(&style.dim(DIVIDER));
                    push_spaces(out, geom.gutter.saturating_add(2));
                    out.push_str(&style.dim(chunk));
                } else {
                    out.push_str(&style.dim(DIVIDER_EMPTY_RIGHT));
                }
                out.push('\n');
            }
        }
        SideBySideOverflow::Truncate => {
            match left_marker {
                Some(marker) => {
                    push_spaces(out, geom.gutter.saturating_add(2));
                    let (clipped, total_w, truncated) =
                        truncate_with_overflow(marker, geom.content_width);
                    out.push_str(&style.dim(clipped));
                    if truncated {
                        out.push_str(&style.dim(OVERFLOW_MARKER));
                    }
                    push_spaces(out, geom.content_width.saturating_sub(total_w));
                }
                None => {
                    push_spaces(out, geom.total_pane_width());
                }
            }
            match right_marker {
                Some(marker) => {
                    out.push_str(&style.dim(DIVIDER));
                    push_spaces(out, geom.gutter.saturating_add(2));
                    let (clipped, _, truncated) =
                        truncate_with_overflow(marker, geom.content_width);
                    out.push_str(&style.dim(clipped));
                    if truncated {
                        out.push_str(&style.dim(OVERFLOW_MARKER));
                    }
                }
                None => {
                    out.push_str(&style.dim(DIVIDER_EMPTY_RIGHT));
                }
            }
            out.push('\n');
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_pane_content<FBase, FEmph>(
    out: &mut String,
    chunk: &str,
    chunk_width: usize,
    chunk_start: usize,
    chunk_end: usize,
    truncated: bool,
    ranges: Option<&[IntralineRange]>,
    content_width: usize,
    pad_right: bool,
    style: Style,
    paint_base: FBase,
    paint_emph: FEmph,
) where
    FBase: Fn(&str) -> String,
    FEmph: Fn(&str) -> String,
{
    if let Some(ranges) = ranges {
        let mut buf = String::new();
        let mut in_emph = false;
        for &(start, end, is_emph) in ranges {
            if end <= chunk_start {
                continue;
            }
            if start >= chunk_end {
                break;
            }
            let local_start = start.saturating_sub(chunk_start);
            let local_end = end.min(chunk_end).saturating_sub(chunk_start);
            let Some(piece) = chunk.get(local_start..local_end) else {
                continue;
            };
            if piece.is_empty() {
                continue;
            }
            if is_emph != in_emph {
                if !buf.is_empty() {
                    if in_emph {
                        out.push_str(&paint_emph(&buf));
                    } else {
                        out.push_str(&paint_base(&buf));
                    }
                    buf.clear();
                }
                in_emph = is_emph;
            }
            buf.push_str(piece);
        }
        if !buf.is_empty() {
            if in_emph {
                out.push_str(&paint_emph(&buf));
            } else {
                out.push_str(&paint_base(&buf));
            }
        }
    } else if !chunk.is_empty() {
        out.push_str(&paint_base(chunk));
    }

    if truncated {
        out.push_str(&style.dim(OVERFLOW_MARKER));
    }

    if pad_right {
        push_spaces(out, content_width.saturating_sub(chunk_width));
    }
}

fn compute_intraline_ranges(
    old_text: &str,
    new_text: &str,
) -> (Vec<IntralineRange>, Vec<IntralineRange>) {
    let old_tokens = tokenize_intraline(old_text);
    let new_tokens = tokenize_intraline(new_text);
    let old_bytes: Vec<&[u8]> = old_tokens.iter().map(|t| t.as_bytes()).collect();
    let new_bytes: Vec<&[u8]> = new_tokens.iter().map(|t| t.as_bytes()).collect();

    let mut runs = Vec::new();
    collect_matches(
        &old_bytes,
        0,
        old_bytes.len(),
        &new_bytes,
        0,
        new_bytes.len(),
        &mut runs,
    );

    let mut old_matched = vec![false; old_tokens.len()];
    let mut new_matched = vec![false; new_tokens.len()];
    for (a_start, b_start, len) in runs {
        for offset in 0..len {
            if let Some(slot) = old_matched.get_mut(a_start.saturating_add(offset)) {
                *slot = true;
            }
            if let Some(slot) = new_matched.get_mut(b_start.saturating_add(offset)) {
                *slot = true;
            }
        }
    }

    let old_ranges = tokens_to_ranges(&old_tokens, &old_matched);
    let new_ranges = tokens_to_ranges(&new_tokens, &new_matched);
    (old_ranges, new_ranges)
}

fn tokens_to_ranges(tokens: &[&str], matched: &[bool]) -> Vec<IntralineRange> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut pos = 0usize;
    for (tok, &is_matched) in tokens.iter().zip(matched.iter()) {
        let end = pos.saturating_add(tok.len());
        out.push((pos, end, !is_matched));
        pos = end;
    }
    out
}

fn push_lineno(out: &mut String, lineno: usize, gutter: usize, style: Style) {
    let formatted = format!("{lineno:>gutter$}");
    out.push_str(&style.dim(&formatted));
}

fn push_spaces(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}

/// Expands horizontal tabs (`\t`) to spaces at fixed [`TAB_WIDTH`]-column stops
/// while tracking Unicode display widths of intervening segments.
fn expand_tabs(text: &str) -> String {
    if !text.contains('\t') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut col = 0usize;
    let mut first = true;
    for segment in text.split('\t') {
        if !first {
            let rem = col.checked_rem(TAB_WIDTH).unwrap_or(0);
            let spaces = TAB_WIDTH.saturating_sub(rem);
            push_spaces(&mut out, spaces);
            col = col.saturating_add(spaces);
        }
        first = false;
        out.push_str(segment);
        col = col.saturating_add(display_width(segment));
    }
    out
}

/// Parses `@@ -old_start[,old_count] +new_start[,new_count] @@` into
/// `(old_start, old_count, new_start, new_count)`.
fn parse_hunk_ranges(header: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = header.strip_prefix("@@ ")?;
    let end = rest.find(" @@")?;
    let ranges = rest.get(..end)?;
    let mut parts = ranges.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let (old_start, old_count) = parse_range_pair(old_part)?;
    let (new_start, new_count) = parse_range_pair(new_part)?;
    Some((old_start, old_count, new_start, new_count))
}

fn parse_range_pair(part: &str) -> Option<(usize, usize)> {
    if let Some((start_str, count_str)) = part.split_once(',') {
        Some((start_str.parse().ok()?, count_str.parse().ok()?))
    } else {
        Some((part.parse().ok()?, 1))
    }
}

fn compute_gutter_width(patch: &str) -> usize {
    let mut max_line = 0usize;
    for PatchLine { text: line, .. } in split_patch_lines(patch) {
        if line.starts_with("@@ ")
            && let Some((os, oc, ns, nc)) = parse_hunk_ranges(line)
        {
            max_line = max_line
                .max(os.saturating_add(oc))
                .max(ns.saturating_add(nc));
        }
    }
    digit_count(max_line).max(MIN_GUTTER_WIDTH)
}

fn digit_count(mut n: usize) -> usize {
    if n == 0 {
        return 1;
    }
    let mut digits = 0usize;
    while n > 0 {
        digits = digits.saturating_add(1);
        n = n.checked_div(10).unwrap_or(0);
    }
    digits
}
