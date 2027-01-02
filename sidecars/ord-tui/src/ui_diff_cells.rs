//! Two-column side-by-side diff projection and display-width span slicing/wrapping.
//!
//! All untrusted patch text is sanitized with [`sanitize_code_line`] before
//! tokenization, width slicing, or span construction.

use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::sanitize::sanitize_code_line;
use crate::theme::Theme;
use crate::ui_diff::{
    added_base_style, deleted_base_style, is_file_diff_header, no_newline_style,
    render_hunk_header_line, render_intraline_pair, HunkRenderState, MAX_INTRALINE_LINE_BYTES,
    MAX_INTRALINE_RUN_LINES,
};
use crate::ui_diff_split::{
    parse_hunk_header_starts, render_non_hunk_line, EffectiveDiffLayout, NumberedDiffLine,
    ProjectedDiff, MIN_SPLIT_PANE_WIDTH,
};
use crate::ui_syntax::{detect_language, highlight_change_line, highlight_context_line, Language};

/// Minimum usable code columns per side before falling back to unified mode.
const MIN_SPLIT_CONTENT_WIDTH: usize = 8;

/// Center divider between left (old) and right (new) columns in split mode.
pub(crate) const DIVIDER: &str = " │ ";
const DIVIDER_WIDTH: usize = 3;

#[derive(Debug, Clone, Copy)]
pub(crate) struct SplitGeometry {
    pub(crate) gutter_width: usize,
    pub(crate) left_content_width: usize,
    pub(crate) right_content_width: usize,
    pub(crate) inner_width: usize,
}

impl SplitGeometry {
    pub(crate) fn from_width_and_gutter(inner_width: u16, gutter_width: usize) -> Option<Self> {
        if inner_width < MIN_SPLIT_PANE_WIDTH {
            return None;
        }
        let total = usize::from(inner_width);
        let available = total.saturating_sub(DIVIDER_WIDTH);
        let left_total = available / 2;
        let right_total = available.saturating_sub(left_total);
        let overhead = gutter_width.saturating_add(2);
        let left_content_width = left_total.saturating_sub(overhead);
        let right_content_width = right_total.saturating_sub(overhead);
        if left_content_width < MIN_SPLIT_CONTENT_WIDTH
            || right_content_width < MIN_SPLIT_CONTENT_WIDTH
        {
            return None;
        }
        Some(Self {
            gutter_width,
            left_content_width,
            right_content_width,
            inner_width: total,
        })
    }

    pub(crate) fn left_total_width(self) -> usize {
        self.gutter_width
            .saturating_add(2)
            .saturating_add(self.left_content_width)
    }

    pub(crate) fn right_total_width(self) -> usize {
        self.gutter_width
            .saturating_add(2)
            .saturating_add(self.right_content_width)
    }
}

struct SplitCell {
    lineno: Option<usize>,
    sign: char,
    sign_style: Style,
    spans: Vec<Span<'static>>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn project_split_patch(
    patch: &str,
    path: Option<&str>,
    theme: &Theme,
    hunk_state: HunkRenderState<'_>,
    geom: SplitGeometry,
    wrap_code: bool,
    hscroll: u16,
) -> ProjectedDiff {
    let language = path.and_then(|p| detect_language(p.as_bytes()));
    let hscroll_cols = if wrap_code { 0 } else { usize::from(hscroll) };
    let mut out = Vec::new();
    let mut hunk_row_offsets = Vec::new();
    let mut in_hunk = false;
    let mut hunk_index: usize = 0;
    let mut old_lineno: usize = 1;
    let mut new_lineno: usize = 1;
    let mut deleted: Vec<NumberedDiffLine> = Vec::new();
    let mut added: Vec<NumberedDiffLine> = Vec::new();

    for line in patch.lines() {
        if in_hunk && is_file_diff_header(line) {
            flush_split_run(
                &mut out,
                &mut deleted,
                &mut added,
                language,
                theme,
                geom,
                wrap_code,
                hscroll_cols,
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
                hunk_row_offsets.push(u16::try_from(out.len()).unwrap_or(u16::MAX));
                let header = render_hunk_header_line(line, hunk_index, hunk_state, theme);
                push_full_width_line(&mut out, header, geom.inner_width, wrap_code);
                in_hunk = true;
            } else {
                let header = render_non_hunk_line(line, theme);
                push_full_width_line(&mut out, header, geom.inner_width, wrap_code);
            }
            continue;
        }

        if line.starts_with("@@") {
            flush_split_run(
                &mut out,
                &mut deleted,
                &mut added,
                language,
                theme,
                geom,
                wrap_code,
                hscroll_cols,
            );
            hunk_index += 1;
            if let Some((os, ns)) = parse_hunk_header_starts(line) {
                old_lineno = os;
                new_lineno = ns;
            }
            hunk_row_offsets.push(u16::try_from(out.len()).unwrap_or(u16::MAX));
            let header = render_hunk_header_line(line, hunk_index, hunk_state, theme);
            push_full_width_line(&mut out, header, geom.inner_width, wrap_code);
        } else if line.starts_with("\\ ") {
            let sanitized = sanitize_code_line(line).into_owned();
            if let Some(last) = added.last_mut() {
                last.trailing_markers.push(sanitized);
            } else if let Some(last) = deleted.last_mut() {
                last.trailing_markers.push(sanitized);
            } else {
                let left_cell = SplitCell {
                    lineno: None,
                    sign: ' ',
                    sign_style: no_newline_style(theme),
                    spans: vec![Span::styled(sanitized.clone(), no_newline_style(theme))],
                };
                let right_cell = SplitCell {
                    lineno: None,
                    sign: ' ',
                    sign_style: no_newline_style(theme),
                    spans: vec![Span::styled(sanitized, no_newline_style(theme))],
                };
                emit_split_pair_rows(
                    &mut out,
                    Some(&left_cell),
                    Some(&right_cell),
                    geom,
                    wrap_code,
                    hscroll_cols,
                    theme,
                );
            }
        } else if let Some(rest) = line.strip_prefix('-') {
            if !added.is_empty() {
                flush_split_run(
                    &mut out,
                    &mut deleted,
                    &mut added,
                    language,
                    theme,
                    geom,
                    wrap_code,
                    hscroll_cols,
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
            flush_split_run(
                &mut out,
                &mut deleted,
                &mut added,
                language,
                theme,
                geom,
                wrap_code,
                hscroll_cols,
            );
            let sanitized = sanitize_code_line(rest);
            let ctx_spans =
                strip_leading_prefix_char(highlight_context_line(&sanitized, language, theme));
            let left_cell = SplitCell {
                lineno: Some(old_lineno),
                sign: ' ',
                sign_style: Style::default(),
                spans: ctx_spans.clone(),
            };
            let right_cell = SplitCell {
                lineno: Some(new_lineno),
                sign: ' ',
                sign_style: Style::default(),
                spans: ctx_spans,
            };
            emit_split_pair_rows(
                &mut out,
                Some(&left_cell),
                Some(&right_cell),
                geom,
                wrap_code,
                hscroll_cols,
                theme,
            );
            old_lineno = old_lineno.saturating_add(1);
            new_lineno = new_lineno.saturating_add(1);
        } else {
            flush_split_run(
                &mut out,
                &mut deleted,
                &mut added,
                language,
                theme,
                geom,
                wrap_code,
                hscroll_cols,
            );
            let raw = Line::from(Span::raw(sanitize_code_line(line).into_owned()));
            push_full_width_line(&mut out, raw, geom.inner_width, wrap_code);
        }
    }

    flush_split_run(
        &mut out,
        &mut deleted,
        &mut added,
        language,
        theme,
        geom,
        wrap_code,
        hscroll_cols,
    );

    ProjectedDiff {
        lines: out,
        hunk_row_offsets,
        effective_layout: EffectiveDiffLayout::SideBySide,
        paragraph_wrap: false,
        paragraph_hscroll: 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn flush_split_run(
    out: &mut Vec<Line<'static>>,
    deleted: &mut Vec<NumberedDiffLine>,
    added: &mut Vec<NumberedDiffLine>,
    language: Option<Language>,
    theme: &Theme,
    geom: SplitGeometry,
    wrap_code: bool,
    hscroll_cols: usize,
) {
    if deleted.is_empty() && added.is_empty() {
        return;
    }

    let can_pair = !deleted.is_empty()
        && !added.is_empty()
        && deleted.len() <= MAX_INTRALINE_RUN_LINES
        && added.len() <= MAX_INTRALINE_RUN_LINES;

    let del_items = std::mem::take(deleted);
    let add_items = std::mem::take(added);
    let total_rows = del_items.len().max(add_items.len());

    for idx in 0..total_rows {
        let old_item = del_items.get(idx);
        let new_item = add_items.get(idx);

        let (left_spans, right_spans) = match (old_item, new_item) {
            (Some(old_l), Some(new_l))
                if can_pair
                    && old_l.body.len() <= MAX_INTRALINE_LINE_BYTES
                    && new_l.body.len() <= MAX_INTRALINE_LINE_BYTES =>
            {
                let (del_line, add_line) =
                    render_intraline_pair(&old_l.body, &new_l.body, language, theme);
                (
                    Some(strip_leading_prefix_char(del_line)),
                    Some(strip_leading_prefix_char(add_line)),
                )
            }
            (old_opt, new_opt) => (
                old_opt.map(|old_l| {
                    strip_leading_prefix_char(highlight_change_line(
                        '-',
                        &old_l.body,
                        deleted_base_style(theme),
                        language,
                        theme,
                    ))
                }),
                new_opt.map(|new_l| {
                    strip_leading_prefix_char(highlight_change_line(
                        '+',
                        &new_l.body,
                        added_base_style(theme),
                        language,
                        theme,
                    ))
                }),
            ),
        };

        let left_cell = old_item.zip(left_spans).map(|(item, spans)| SplitCell {
            lineno: Some(item.lineno),
            sign: '-',
            sign_style: deleted_base_style(theme),
            spans,
        });
        let right_cell = new_item.zip(right_spans).map(|(item, spans)| SplitCell {
            lineno: Some(item.lineno),
            sign: '+',
            sign_style: added_base_style(theme),
            spans,
        });

        emit_split_pair_rows(
            out,
            left_cell.as_ref(),
            right_cell.as_ref(),
            geom,
            wrap_code,
            hscroll_cols,
            theme,
        );

        let left_markers = old_item.map_or(&[][..], |item| item.trailing_markers.as_slice());
        let right_markers = new_item.map_or(&[][..], |item| item.trailing_markers.as_slice());
        let marker_rows = left_markers.len().max(right_markers.len());
        for m_idx in 0..marker_rows {
            let lm = left_markers.get(m_idx).map(|text| SplitCell {
                lineno: None,
                sign: ' ',
                sign_style: no_newline_style(theme),
                spans: vec![Span::styled(text.clone(), no_newline_style(theme))],
            });
            let rm = right_markers.get(m_idx).map(|text| SplitCell {
                lineno: None,
                sign: ' ',
                sign_style: no_newline_style(theme),
                spans: vec![Span::styled(text.clone(), no_newline_style(theme))],
            });
            emit_split_pair_rows(
                out,
                lm.as_ref(),
                rm.as_ref(),
                geom,
                wrap_code,
                hscroll_cols,
                theme,
            );
        }
    }
}

pub(crate) fn push_full_width_line(
    out: &mut Vec<Line<'static>>,
    line: Line<'static>,
    inner_width: usize,
    wrap_code: bool,
) {
    let max_width = inner_width.max(1);
    if wrap_code {
        for (row_spans, _) in wrap_spans_to_width(&line.spans, max_width) {
            out.push(Line::from(row_spans));
        }
    } else {
        let (sliced, _) = slice_spans_hscroll(&line.spans, 0, max_width);
        out.push(Line::from(sliced));
    }
}

fn emit_split_pair_rows(
    out: &mut Vec<Line<'static>>,
    left: Option<&SplitCell>,
    right: Option<&SplitCell>,
    geom: SplitGeometry,
    wrap_code: bool,
    hscroll_cols: usize,
    theme: &Theme,
) {
    let divider_style = Style::default().fg(theme.border_unfocused);
    if !wrap_code {
        let mut row_spans = Vec::new();
        push_split_side(
            &mut row_spans,
            left,
            true,
            geom.gutter_width,
            geom.left_content_width,
            geom.left_total_width(),
            hscroll_cols,
            theme,
        );
        row_spans.push(Span::styled(DIVIDER, divider_style));
        push_split_side(
            &mut row_spans,
            right,
            true,
            geom.gutter_width,
            geom.right_content_width,
            geom.right_total_width(),
            hscroll_cols,
            theme,
        );
        out.push(Line::from(row_spans));
        return;
    }

    let left_wrapped = left.map(|cell| wrap_spans_to_width(&cell.spans, geom.left_content_width));
    let right_wrapped =
        right.map(|cell| wrap_spans_to_width(&cell.spans, geom.right_content_width));
    let row_count = left_wrapped
        .as_ref()
        .map_or(1, Vec::len)
        .max(right_wrapped.as_ref().map_or(1, Vec::len));

    for row_idx in 0..row_count {
        let mut row_spans = Vec::new();
        match (
            left,
            left_wrapped.as_ref().and_then(|rows| rows.get(row_idx)),
        ) {
            (Some(cell), Some((content_spans, content_w))) => {
                push_split_gutter(
                    &mut row_spans,
                    if row_idx == 0 { cell.lineno } else { None },
                    if row_idx == 0 { cell.sign } else { ' ' },
                    cell.sign_style,
                    geom.gutter_width,
                    theme,
                );
                row_spans.extend(content_spans.iter().cloned());
                pad_to_width(&mut row_spans, *content_w, geom.left_content_width);
            }
            _ => {
                row_spans.push(Span::raw(" ".repeat(geom.left_total_width())));
            }
        }
        row_spans.push(Span::styled(DIVIDER, divider_style));
        match (
            right,
            right_wrapped.as_ref().and_then(|rows| rows.get(row_idx)),
        ) {
            (Some(cell), Some((content_spans, content_w))) => {
                push_split_gutter(
                    &mut row_spans,
                    if row_idx == 0 { cell.lineno } else { None },
                    if row_idx == 0 { cell.sign } else { ' ' },
                    cell.sign_style,
                    geom.gutter_width,
                    theme,
                );
                row_spans.extend(content_spans.iter().cloned());
                pad_to_width(&mut row_spans, *content_w, geom.right_content_width);
            }
            _ => {
                row_spans.push(Span::raw(" ".repeat(geom.right_total_width())));
            }
        }
        out.push(Line::from(row_spans));
    }
}

#[allow(clippy::too_many_arguments)]
fn push_split_side(
    out: &mut Vec<Span<'static>>,
    cell: Option<&SplitCell>,
    show_gutter: bool,
    gutter_width: usize,
    content_width: usize,
    total_width: usize,
    hscroll_cols: usize,
    theme: &Theme,
) {
    let Some(cell) = cell else {
        out.push(Span::raw(" ".repeat(total_width)));
        return;
    };
    push_split_gutter(
        out,
        if show_gutter { cell.lineno } else { None },
        if show_gutter { cell.sign } else { ' ' },
        cell.sign_style,
        gutter_width,
        theme,
    );
    let (sliced, rendered_w) = slice_spans_hscroll(&cell.spans, hscroll_cols, content_width);
    out.extend(sliced);
    pad_to_width(out, rendered_w, content_width);
}

pub(crate) fn push_split_gutter(
    out: &mut Vec<Span<'static>>,
    lineno: Option<usize>,
    sign: char,
    sign_style: Style,
    gutter_width: usize,
    theme: &Theme,
) {
    let num_text = lineno.map_or_else(
        || " ".repeat(gutter_width + 1),
        |n| format!("{n:>gutter_width$} "),
    );
    out.push(Span::styled(num_text, Style::default().fg(theme.muted)));
    out.push(Span::styled(sign.to_string(), sign_style));
}

pub(crate) fn pad_to_width(
    out: &mut Vec<Span<'static>>,
    current_width: usize,
    target_width: usize,
) {
    if current_width < target_width {
        out.push(Span::raw(" ".repeat(target_width - current_width)));
    }
}

pub(crate) fn strip_leading_prefix_char(line: Line<'static>) -> Vec<Span<'static>> {
    let mut out = Vec::with_capacity(line.spans.len());
    let mut stripped = false;
    for span in line.spans {
        if !stripped && !span.content.is_empty() {
            let mut chars = span.content.chars();
            let _ = chars.next();
            let rest = chars.as_str();
            stripped = true;
            if !rest.is_empty() {
                out.push(Span::styled(rest.to_owned(), span.style));
            }
        } else {
            out.push(span);
        }
    }
    out
}

fn char_display_width(ch: char) -> usize {
    if ch.is_ascii() {
        return usize::from((0x20u8..=0x7eu8).contains(&(ch as u8)));
    }
    let mut buf = [0u8; 4];
    Span::raw(&*ch.encode_utf8(&mut buf)).width()
}

/// Slices `spans` horizontally by skipping `hscroll` display columns and taking
/// at most `max_width` display columns, preserving span styles and UTF-8 char
/// boundaries without panicking on multibyte or wide characters.
pub(crate) fn slice_spans_hscroll(
    spans: &[Span<'static>],
    hscroll: usize,
    max_width: usize,
) -> (Vec<Span<'static>>, usize) {
    if max_width == 0 {
        return (Vec::new(), 0);
    }
    let mut out = Vec::new();
    let mut col = 0usize;
    let mut taken = 0usize;

    for span in spans {
        if taken >= max_width {
            break;
        }
        let mut buf = String::new();
        for ch in span.content.chars() {
            let w = char_display_width(ch);
            let next_col = col.saturating_add(w);
            if next_col <= hscroll {
                col = next_col;
                continue;
            }
            if col < hscroll && next_col > hscroll {
                // Wide char straddles the left hscroll boundary: emit a space placeholder.
                let visible_part = next_col.saturating_sub(hscroll);
                if taken.saturating_add(visible_part) <= max_width {
                    for _ in 0..visible_part {
                        buf.push(' ');
                    }
                    taken = taken.saturating_add(visible_part);
                }
                col = next_col;
                continue;
            }
            if taken.saturating_add(w) > max_width {
                taken = max_width;
                break;
            }
            buf.push(ch);
            taken = taken.saturating_add(w);
            col = next_col;
        }
        if !buf.is_empty() {
            out.push(Span::styled(buf, span.style));
        }
    }

    (out, taken)
}

/// Wraps `spans` into visual rows of display width `<= max_width.max(1)`,
/// preserving span styles and UTF-8 char boundaries. Always returns at least one row.
pub(crate) fn wrap_spans_to_width(
    spans: &[Span<'static>],
    max_width: usize,
) -> Vec<(Vec<Span<'static>>, usize)> {
    let limit = max_width.max(1);
    let mut rows: Vec<(Vec<Span<'static>>, usize)> = Vec::new();
    let mut cur_spans: Vec<Span<'static>> = Vec::new();
    let mut cur_width = 0usize;

    for span in spans {
        let mut buf = String::new();
        for ch in span.content.chars() {
            let w = char_display_width(ch);
            if cur_width > 0 && cur_width.saturating_add(w) > limit {
                if !buf.is_empty() {
                    cur_spans.push(Span::styled(std::mem::take(&mut buf), span.style));
                }
                rows.push((std::mem::take(&mut cur_spans), cur_width));
                cur_width = 0;
            }
            buf.push(ch);
            cur_width = cur_width.saturating_add(w);
        }
        if !buf.is_empty() {
            cur_spans.push(Span::styled(buf, span.style));
        }
    }

    if !cur_spans.is_empty() || rows.is_empty() {
        rows.push((cur_spans, cur_width));
    }
    rows
}
