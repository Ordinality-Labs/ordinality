//! Shared single-pass diff projection for unified (with dual line-number gutters)
//! and two-column side-by-side rendering inside `Tab::Diff`.
//!
//! All untrusted patch text is sanitized with [`sanitize_code_line`] before
//! tokenization, width slicing, or span construction.

use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::config::DiffLayout;
use crate::sanitize::sanitize_code_line;
use crate::theme::Theme;
use crate::ui_diff::{
    added_base_style, deleted_base_style, file_header_style, is_file_diff_header, is_meta_header,
    meta_header_style, no_newline_style, render_hunk_header_line, render_intraline_pair,
    HunkRenderState, MAX_INTRALINE_LINE_BYTES, MAX_INTRALINE_RUN_LINES,
};
use crate::ui_diff_cells::{project_split_patch, SplitGeometry};
use crate::ui_modals::wrapped_lines_rows;
use crate::ui_syntax::{detect_language, highlight_change_line, highlight_context_line, Language};

/// Minimum right-pane inner width required to render two-column side-by-side diffs
/// (matches `MIN_SIDE_BY_SIDE_WIDTH` in `pqvcs-cli-engine`).
pub(crate) const MIN_SPLIT_PANE_WIDTH: u16 = 60;

/// Effective diff layout after applying automatic narrow-terminal fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EffectiveDiffLayout {
    Unified,
    SideBySide,
    UnifiedNarrowFallback,
}

/// Result of projecting a unified patch into rendered [`Line`]s and exact visual
/// hunk header row offsets in a single pass.
#[derive(Debug)]
pub(crate) struct ProjectedDiff {
    pub(crate) lines: Vec<Line<'static>>,
    pub(crate) hunk_row_offsets: Vec<u16>,
    pub(crate) effective_layout: EffectiveDiffLayout,
    pub(crate) paragraph_wrap: bool,
    pub(crate) paragraph_hscroll: u16,
}

pub(crate) struct NumberedDiffLine {
    pub(crate) lineno: usize,
    pub(crate) body: String,
    pub(crate) trailing_markers: Vec<String>,
}

/// Parses `@@ -old_start[,old_count] +new_start[,new_count] @@` returning `(old_start, new_start)`.
pub(crate) fn parse_hunk_header_starts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@")?.trim_start();
    let range_part = rest.split("@@").next()?.trim();
    let mut parts = range_part.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let old_start = old_part.split(',').next()?.parse::<usize>().ok()?;
    let new_start = new_part.split(',').next()?.parse::<usize>().ok()?;
    Some((old_start, new_start))
}

/// Computes the minimum digit width needed to align all old/new line numbers
/// in `patch`, with a floor of 4 digits to match `Tab::Blame`.
pub(crate) fn compute_gutter_width(patch: &str) -> usize {
    let mut in_hunk = false;
    let mut old_line = 1usize;
    let mut new_line = 1usize;
    let mut max_line = 1usize;

    for line in patch.lines() {
        if in_hunk && is_file_diff_header(line) {
            in_hunk = false;
            continue;
        }
        if line.starts_with("@@") {
            in_hunk = true;
            if let Some((os, ns)) = parse_hunk_header_starts(line) {
                old_line = os;
                new_line = ns;
                max_line = max_line.max(os).max(ns);
            }
            continue;
        }
        if !in_hunk {
            continue;
        }
        if line.starts_with('-') {
            max_line = max_line.max(old_line);
            old_line = old_line.saturating_add(1);
        } else if line.starts_with('+') {
            max_line = max_line.max(new_line);
            new_line = new_line.saturating_add(1);
        } else if line.starts_with(' ') {
            max_line = max_line.max(old_line).max(new_line);
            old_line = old_line.saturating_add(1);
            new_line = new_line.saturating_add(1);
        }
    }

    let mut digits = 1usize;
    let mut n = max_line;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits.max(4)
}

#[cfg(test)]
std::thread_local! {
    static PROJECT_PATCH_LINES_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_project_patch_lines_call_count() {
    PROJECT_PATCH_LINES_CALLS.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn project_patch_lines_call_count() -> usize {
    PROJECT_PATCH_LINES_CALLS.with(std::cell::Cell::get)
}

/// Projects `patch` into styled Ratatui lines and exact visual hunk row offsets
/// for the requested [`DiffLayout`] and pane geometry.
#[allow(clippy::too_many_arguments)]
pub(crate) fn project_patch_lines(
    patch: &str,
    path: Option<&str>,
    theme: &Theme,
    hunk_state: HunkRenderState<'_>,
    requested_layout: DiffLayout,
    inner_width: u16,
    wrap_code: bool,
    hscroll: u16,
) -> ProjectedDiff {
    #[cfg(test)]
    PROJECT_PATCH_LINES_CALLS.with(|c| c.set(c.get() + 1));

    let gutter_width = compute_gutter_width(patch);
    match requested_layout {
        DiffLayout::Unified => project_unified_patch(
            patch,
            path,
            theme,
            hunk_state,
            gutter_width,
            inner_width,
            wrap_code,
            hscroll,
            EffectiveDiffLayout::Unified,
        ),
        DiffLayout::SideBySide => {
            if let Some(geom) = SplitGeometry::from_width_and_gutter(inner_width, gutter_width) {
                project_split_patch(patch, path, theme, hunk_state, geom, wrap_code, hscroll)
            } else {
                project_unified_patch(
                    patch,
                    path,
                    theme,
                    hunk_state,
                    gutter_width,
                    inner_width,
                    wrap_code,
                    hscroll,
                    EffectiveDiffLayout::UnifiedNarrowFallback,
                )
            }
        }
    }
}

fn format_unified_gutter(
    old: Option<usize>,
    new: Option<usize>,
    width: usize,
    theme: &Theme,
) -> Span<'static> {
    let old_str = old.map_or_else(|| " ".repeat(width), |n| format!("{n:>width$}"));
    let new_str = new.map_or_else(|| " ".repeat(width), |n| format!("{n:>width$}"));
    Span::styled(
        format!("{old_str} {new_str}: "),
        Style::default().fg(theme.muted),
    )
}

fn prepend_span(mut line: Line<'static>, prefix: Span<'static>) -> Line<'static> {
    let mut spans = Vec::with_capacity(line.spans.len() + 1);
    spans.push(prefix);
    spans.append(&mut line.spans);
    line.spans = spans;
    line
}

#[allow(clippy::too_many_arguments)]
fn project_unified_patch(
    patch: &str,
    path: Option<&str>,
    theme: &Theme,
    hunk_state: HunkRenderState<'_>,
    gutter_width: usize,
    inner_width: u16,
    wrap_code: bool,
    hscroll: u16,
    effective_layout: EffectiveDiffLayout,
) -> ProjectedDiff {
    let language = path.and_then(|p| detect_language(p.as_bytes()));
    let mut out = Vec::new();
    let mut logical_hunk_indices = Vec::new();
    let mut in_hunk = false;
    let mut hunk_index: usize = 0;
    let mut old_lineno: usize = 1;
    let mut new_lineno: usize = 1;
    let mut deleted: Vec<NumberedDiffLine> = Vec::new();
    let mut added: Vec<NumberedDiffLine> = Vec::new();

    for line in patch.lines() {
        if in_hunk && is_file_diff_header(line) {
            flush_unified_run(
                &mut out,
                &mut deleted,
                &mut added,
                gutter_width,
                language,
                theme,
            );
            in_hunk = false;
        }

        if !in_hunk {
            if line.starts_with("@@") {
                hunk_index += 1;
                if let Some((os, ns)) = parse_hunk_header_starts(line) {
                    old_lineno = os;
                    new_lineno = ns;
                }
                logical_hunk_indices.push(out.len());
                out.push(render_hunk_header_line(line, hunk_index, hunk_state, theme));
                in_hunk = true;
            } else {
                out.push(render_non_hunk_line(line, theme));
            }
            continue;
        }

        if line.starts_with("@@") {
            flush_unified_run(
                &mut out,
                &mut deleted,
                &mut added,
                gutter_width,
                language,
                theme,
            );
            hunk_index += 1;
            if let Some((os, ns)) = parse_hunk_header_starts(line) {
                old_lineno = os;
                new_lineno = ns;
            }
            logical_hunk_indices.push(out.len());
            out.push(render_hunk_header_line(line, hunk_index, hunk_state, theme));
        } else if line.starts_with("\\ ") {
            let sanitized = sanitize_code_line(line).into_owned();
            if let Some(last) = added.last_mut() {
                last.trailing_markers.push(sanitized);
            } else if let Some(last) = deleted.last_mut() {
                last.trailing_markers.push(sanitized);
            } else {
                out.push(Line::from(Span::styled(sanitized, no_newline_style(theme))));
            }
        } else if let Some(rest) = line.strip_prefix('-') {
            if !added.is_empty() {
                flush_unified_run(
                    &mut out,
                    &mut deleted,
                    &mut added,
                    gutter_width,
                    language,
                    theme,
                );
            }
            deleted.push(NumberedDiffLine {
                lineno: old_lineno,
                body: sanitize_code_line(rest).into_owned(),
                trailing_markers: Vec::new(),
            });
            old_lineno = old_lineno.saturating_add(1);
        } else if let Some(rest) = line.strip_prefix('+') {
            added.push(NumberedDiffLine {
                lineno: new_lineno,
                body: sanitize_code_line(rest).into_owned(),
                trailing_markers: Vec::new(),
            });
            new_lineno = new_lineno.saturating_add(1);
        } else if let Some(rest) = line.strip_prefix(' ') {
            flush_unified_run(
                &mut out,
                &mut deleted,
                &mut added,
                gutter_width,
                language,
                theme,
            );
            let sanitized = sanitize_code_line(rest);
            let gutter =
                format_unified_gutter(Some(old_lineno), Some(new_lineno), gutter_width, theme);
            let ctx_line = highlight_context_line(&sanitized, language, theme);
            out.push(prepend_span(ctx_line, gutter));
            old_lineno = old_lineno.saturating_add(1);
            new_lineno = new_lineno.saturating_add(1);
        } else {
            flush_unified_run(
                &mut out,
                &mut deleted,
                &mut added,
                gutter_width,
                language,
                theme,
            );
            out.push(Line::from(Span::raw(sanitize_code_line(line).into_owned())));
        }
    }

    flush_unified_run(
        &mut out,
        &mut deleted,
        &mut added,
        gutter_width,
        language,
        theme,
    );

    let hunk_row_offsets = if wrap_code {
        let width = inner_width.max(1);
        let mut visual_row = 0usize;
        let mut prev_idx = 0usize;
        let mut offsets = Vec::with_capacity(logical_hunk_indices.len());
        for idx in logical_hunk_indices {
            let clamped = idx.min(out.len());
            if clamped > prev_idx {
                visual_row =
                    visual_row.saturating_add(wrapped_lines_rows(&out[prev_idx..clamped], width));
                prev_idx = clamped;
            }
            offsets.push(u16::try_from(visual_row).unwrap_or(u16::MAX));
        }
        offsets
    } else {
        logical_hunk_indices
            .into_iter()
            .map(|idx| u16::try_from(idx).unwrap_or(u16::MAX))
            .collect()
    };

    ProjectedDiff {
        lines: out,
        hunk_row_offsets,
        effective_layout,
        paragraph_wrap: wrap_code,
        paragraph_hscroll: if wrap_code { 0 } else { hscroll },
    }
}

pub(crate) fn render_non_hunk_line(line: &str, theme: &Theme) -> Line<'static> {
    if is_file_diff_header(line) || line.starts_with("---") || line.starts_with("+++") {
        Line::from(Span::styled(
            sanitize_code_line(line).into_owned(),
            file_header_style(theme),
        ))
    } else if is_meta_header(line) {
        Line::from(Span::styled(
            sanitize_code_line(line).into_owned(),
            meta_header_style(theme),
        ))
    } else if line.starts_with("\\ ") {
        Line::from(Span::styled(
            sanitize_code_line(line).into_owned(),
            no_newline_style(theme),
        ))
    } else {
        Line::from(Span::raw(sanitize_code_line(line).into_owned()))
    }
}

fn flush_unified_run(
    out: &mut Vec<Line<'static>>,
    deleted: &mut Vec<NumberedDiffLine>,
    added: &mut Vec<NumberedDiffLine>,
    gutter_width: usize,
    language: Option<Language>,
    theme: &Theme,
) {
    if deleted.is_empty() && added.is_empty() {
        return;
    }

    let can_pair = !deleted.is_empty()
        && !added.is_empty()
        && deleted.len() <= MAX_INTRALINE_RUN_LINES
        && added.len() <= MAX_INTRALINE_RUN_LINES;

    if !can_pair {
        for item in deleted.drain(..) {
            let gutter = format_unified_gutter(Some(item.lineno), None, gutter_width, theme);
            let styled =
                highlight_change_line('-', &item.body, deleted_base_style(theme), language, theme);
            out.push(prepend_span(styled, gutter));
            push_trailing_markers(out, item.trailing_markers, theme);
        }
        for item in added.drain(..) {
            let gutter = format_unified_gutter(None, Some(item.lineno), gutter_width, theme);
            let styled =
                highlight_change_line('+', &item.body, added_base_style(theme), language, theme);
            out.push(prepend_span(styled, gutter));
            push_trailing_markers(out, item.trailing_markers, theme);
        }
        return;
    }

    let pair_count = deleted.len().min(added.len());
    let mut paired_del = Vec::with_capacity(pair_count);
    let mut paired_add = Vec::with_capacity(pair_count);

    for (old_item, new_item) in deleted.iter().zip(added.iter()) {
        if old_item.body.len() <= MAX_INTRALINE_LINE_BYTES
            && new_item.body.len() <= MAX_INTRALINE_LINE_BYTES
        {
            let (del_line, add_line) =
                render_intraline_pair(&old_item.body, &new_item.body, language, theme);
            paired_del.push(del_line);
            paired_add.push(add_line);
        } else {
            paired_del.push(highlight_change_line(
                '-',
                &old_item.body,
                deleted_base_style(theme),
                language,
                theme,
            ));
            paired_add.push(highlight_change_line(
                '+',
                &new_item.body,
                added_base_style(theme),
                language,
                theme,
            ));
        }
    }

    let mut paired_del_iter = paired_del.into_iter();
    for item in deleted.drain(..) {
        let gutter = format_unified_gutter(Some(item.lineno), None, gutter_width, theme);
        let styled = paired_del_iter.next().unwrap_or_else(|| {
            highlight_change_line('-', &item.body, deleted_base_style(theme), language, theme)
        });
        out.push(prepend_span(styled, gutter));
        push_trailing_markers(out, item.trailing_markers, theme);
    }

    let mut paired_add_iter = paired_add.into_iter();
    for item in added.drain(..) {
        let gutter = format_unified_gutter(None, Some(item.lineno), gutter_width, theme);
        let styled = paired_add_iter.next().unwrap_or_else(|| {
            highlight_change_line('+', &item.body, added_base_style(theme), language, theme)
        });
        out.push(prepend_span(styled, gutter));
        push_trailing_markers(out, item.trailing_markers, theme);
    }
}

fn push_trailing_markers(out: &mut Vec<Line<'static>>, markers: Vec<String>, theme: &Theme) {
    for marker in markers {
        out.push(Line::from(Span::styled(marker, no_newline_style(theme))));
    }
}
