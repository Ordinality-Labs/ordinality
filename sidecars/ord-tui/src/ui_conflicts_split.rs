//! Single-pass conflict preview projector for unified and 2-way side-by-side
//! rendering inside `Tab::Conflicts`.
//!
//! All untrusted preview text is sanitized with [`sanitize_code_line`] and all
//! metadata labels with [`sanitize_display`] before tokenization, width
//! slicing, or span construction.

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::app::App;
use crate::config::DiffLayout;
use crate::model::ResolveShowEntry;
use crate::sanitize::{sanitize_code_line, sanitize_display};
use crate::theme::Theme;
use crate::ui_conflicts_parse::{
    is_conflict_block_start, is_conflict_marker_line, parse_two_way_conflict_preview,
    ConflictSegment,
};
use crate::ui_diff::{added_base_style, deleted_base_style};
use crate::ui_diff_cells::{
    pad_to_width, push_full_width_line, push_split_gutter, slice_spans_hscroll,
    strip_leading_prefix_char, wrap_spans_to_width, SplitGeometry, DIVIDER,
};
use crate::ui_diff_split::MIN_SPLIT_PANE_WIDTH;
use crate::ui_modals::wrapped_lines_rows;
use crate::ui_syntax::{detect_language, highlight_change_line, highlight_code_spans, Language};

/// Effective conflict preview layout after applying automatic fallbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EffectiveConflictLayout {
    Unified,
    SideBySide,
    UnifiedNarrowFallback,
    UnifiedMultiSidedFallback,
    UnifiedMalformedFallback,
}

/// Result of projecting a conflict preview into rendered [`Line`]s and exact
/// visual hunk row offsets in a single pass.
pub(crate) struct ProjectedConflict {
    pub(crate) lines: Vec<Line<'static>>,
    pub(crate) hunk_row_offsets: Vec<u16>,
    pub(crate) effective_layout: EffectiveConflictLayout,
    pub(crate) paragraph_wrap: bool,
    pub(crate) paragraph_hscroll: u16,
}

fn active_marker_style(theme: &Theme) -> Style {
    Style::default()
        .fg(theme.warning)
        .bg(theme.diff_hunk_focused_bg)
        .add_modifier(Modifier::BOLD)
}

fn inactive_marker_style(theme: &Theme) -> Style {
    Style::default()
        .fg(theme.warning)
        .add_modifier(Modifier::BOLD)
}

fn compute_conflict_gutter_width(preview: &str) -> usize {
    let max_line = preview.lines().count().max(1);
    let mut digits = 1usize;
    let mut n = max_line;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits.max(4)
}

/// Builds the sanitized metadata header lines rendered above `entry.preview`.
fn build_conflict_header_lines(
    app: &App,
    entry: &ResolveShowEntry,
    theme: &Theme,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(format!(
        "Path:       {}",
        sanitize_display(&entry.path)
    )));
    lines.push(Line::from(format!(
        "Kind:       {}",
        sanitize_display(&entry.kind)
    )));
    lines.push(Line::from(format!(
        "Origin:     {}",
        sanitize_display(entry.origin.as_deref().unwrap_or("-"))
    )));
    lines.push(Line::from(format!(
        "Hunks:      {}",
        entry
            .hunk_count
            .map_or_else(|| "-".to_owned(), |n| n.to_string())
    )));
    lines.push(Line::from(format!(
        "On Disk:    {}",
        if entry.modified_on_disk {
            "modified"
        } else {
            "unchanged"
        }
    )));
    lines.push(Line::from(format!(
        "Multi-side: {}",
        if entry.multi_sided { "yes" } else { "no" }
    )));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Sides:",
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    )));
    if entry.sides.is_empty() {
        lines.push(Line::from("  (no side summaries)"));
    } else {
        for s in &entry.sides {
            lines.push(Line::from(format!(
                "  - [{}] {}: {}",
                sanitize_display(&s.role),
                sanitize_display(&s.label),
                sanitize_display(&s.display_summary())
            )));
        }
    }
    if !entry.hunks.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Hunks (n/N to select, h to take selected hunk):",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        let active_idx = app
            .conflict_hunk_selected
            .min(entry.hunks.len().saturating_sub(1));
        for (idx, h) in entry.hunks.iter().enumerate() {
            let marker = if idx == active_idx { ">" } else { " " };
            let style = if idx == active_idx {
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            lines.push(Line::from(Span::styled(
                format!(
                    "  {marker} Hunk {} (lines {}-{}) [{}]",
                    h.index,
                    h.start_line,
                    h.end_line,
                    sanitize_display(&h.available_sides.join(", "))
                ),
                style,
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Preview:",
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    )));
    lines
}

fn active_block_index(app: &App, entry: &ResolveShowEntry, block_count: usize) -> Option<usize> {
    if block_count == 0 {
        None
    } else if !entry.hunks.is_empty() {
        let clamped_hunk = app
            .conflict_hunk_selected
            .min(entry.hunks.len().saturating_sub(1));
        (clamped_hunk < block_count).then_some(clamped_hunk)
    } else {
        Some(app.conflict_hunk_selected.min(block_count - 1))
    }
}

/// Projects the active `Tab::Conflicts` preview into styled Ratatui lines and
/// exact visual hunk row offsets in a single pass.
pub(crate) fn project_conflict_preview(
    app: &App,
    theme: &Theme,
    inner_width: u16,
) -> ProjectedConflict {
    let Some(entry) = app.conflict_preview.as_ref() else {
        let msg = if app.is_conflict_preview_loading() {
            "Loading conflict preview..."
        } else if app.selected_conflict().is_none() {
            "No active conflict selected."
        } else {
            "Select a conflict or press Enter to load preview."
        };
        let effective_layout = match app.diff_layout {
            DiffLayout::Unified => EffectiveConflictLayout::Unified,
            DiffLayout::SideBySide => {
                if inner_width < MIN_SPLIT_PANE_WIDTH {
                    EffectiveConflictLayout::UnifiedNarrowFallback
                } else {
                    EffectiveConflictLayout::SideBySide
                }
            }
        };
        return ProjectedConflict {
            lines: vec![Line::from(msg)],
            hunk_row_offsets: Vec::new(),
            effective_layout,
            paragraph_wrap: app.wrap_code,
            paragraph_hscroll: if app.wrap_code {
                0
            } else {
                app.conflict_hscroll
            },
        };
    };

    if entry.preview.trim().is_empty() {
        let mut lines = build_conflict_header_lines(app, entry, theme);
        lines.push(Line::from(Span::styled(
            "  (no inline preview available)",
            Style::default().fg(theme.muted),
        )));
        let effective_layout = match app.diff_layout {
            DiffLayout::Unified => EffectiveConflictLayout::Unified,
            DiffLayout::SideBySide => {
                if entry.multi_sided {
                    EffectiveConflictLayout::UnifiedMultiSidedFallback
                } else if inner_width < MIN_SPLIT_PANE_WIDTH {
                    EffectiveConflictLayout::UnifiedNarrowFallback
                } else {
                    EffectiveConflictLayout::SideBySide
                }
            }
        };
        return ProjectedConflict {
            lines,
            hunk_row_offsets: Vec::new(),
            effective_layout,
            paragraph_wrap: app.wrap_code,
            paragraph_hscroll: if app.wrap_code {
                0
            } else {
                app.conflict_hscroll
            },
        };
    }

    let language = detect_language(entry.path.as_bytes());
    match app.diff_layout {
        DiffLayout::Unified => project_unified_conflict(
            app,
            entry,
            language,
            theme,
            inner_width,
            EffectiveConflictLayout::Unified,
        ),
        DiffLayout::SideBySide => {
            if entry.multi_sided {
                return project_unified_conflict(
                    app,
                    entry,
                    language,
                    theme,
                    inner_width,
                    EffectiveConflictLayout::UnifiedMultiSidedFallback,
                );
            }
            let gutter_width = compute_conflict_gutter_width(&entry.preview);
            let Some(geom) = SplitGeometry::from_width_and_gutter(inner_width, gutter_width) else {
                return project_unified_conflict(
                    app,
                    entry,
                    language,
                    theme,
                    inner_width,
                    EffectiveConflictLayout::UnifiedNarrowFallback,
                );
            };
            match parse_two_way_conflict_preview(&entry.preview) {
                Ok(segments) => {
                    project_split_conflict(app, entry, &segments, language, theme, geom)
                }
                Err(()) => project_unified_conflict(
                    app,
                    entry,
                    language,
                    theme,
                    inner_width,
                    EffectiveConflictLayout::UnifiedMalformedFallback,
                ),
            }
        }
    }
}

fn project_unified_conflict(
    app: &App,
    entry: &ResolveShowEntry,
    language: Option<Language>,
    theme: &Theme,
    inner_width: u16,
    effective_layout: EffectiveConflictLayout,
) -> ProjectedConflict {
    let mut lines = build_conflict_header_lines(app, entry, theme);
    let block_count = entry
        .preview
        .lines()
        .filter(|line| is_conflict_block_start(line))
        .count();
    let active_block_idx = active_block_index(app, entry, block_count);
    let active_style = active_marker_style(theme);
    let inactive_style = inactive_marker_style(theme);

    let mut logical_hunk_indices = Vec::with_capacity(block_count);
    let mut next_block_idx = 0usize;
    let mut in_active_block = false;

    for raw_line in entry.preview.lines() {
        if is_conflict_block_start(raw_line) {
            logical_hunk_indices.push(lines.len());
            in_active_block = active_block_idx == Some(next_block_idx);
            next_block_idx = next_block_idx.saturating_add(1);
            let prefix = if in_active_block { "> " } else { "  " };
            let style = if in_active_block {
                active_style
            } else {
                inactive_style
            };
            lines.push(Line::from(Span::styled(
                format!("{prefix}{}", sanitize_code_line(raw_line)),
                style,
            )));
            continue;
        }
        if is_conflict_marker_line(raw_line) {
            let style = if in_active_block {
                active_style
            } else {
                inactive_style
            };
            lines.push(Line::from(Span::styled(
                sanitize_code_line(raw_line).into_owned(),
                style,
            )));
            if raw_line.starts_with(">>>>>>>") {
                in_active_block = false;
            }
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix('+') {
            let sanitized = sanitize_code_line(rest);
            lines.push(highlight_change_line(
                '+',
                &sanitized,
                added_base_style(theme),
                language,
                theme,
            ));
        } else if let Some(rest) = raw_line.strip_prefix('-') {
            let sanitized = sanitize_code_line(rest);
            lines.push(highlight_change_line(
                '-',
                &sanitized,
                deleted_base_style(theme),
                language,
                theme,
            ));
        } else {
            let sanitized = sanitize_code_line(raw_line);
            lines.push(Line::from(highlight_code_spans(
                &sanitized, language, theme,
            )));
        }
    }

    let hunk_row_offsets = if app.wrap_code {
        let width = inner_width.max(1);
        let mut visual_row = 0usize;
        let mut prev_idx = 0usize;
        let mut offsets = Vec::with_capacity(logical_hunk_indices.len());
        for idx in logical_hunk_indices {
            let clamped = idx.min(lines.len());
            if clamped > prev_idx {
                visual_row =
                    visual_row.saturating_add(wrapped_lines_rows(&lines[prev_idx..clamped], width));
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

    ProjectedConflict {
        lines,
        hunk_row_offsets,
        effective_layout,
        paragraph_wrap: app.wrap_code,
        paragraph_hscroll: if app.wrap_code {
            0
        } else {
            app.conflict_hscroll
        },
    }
}

struct ConflictSplitCell {
    lineno: Option<usize>,
    sign: char,
    sign_style: Style,
    spans: Vec<Span<'static>>,
}

fn project_split_conflict(
    app: &App,
    entry: &ResolveShowEntry,
    segments: &[ConflictSegment],
    language: Option<Language>,
    theme: &Theme,
    geom: SplitGeometry,
) -> ProjectedConflict {
    let wrap_code = app.wrap_code;
    let hscroll_cols = if wrap_code {
        0
    } else {
        usize::from(app.conflict_hscroll)
    };
    let mut out = Vec::new();
    for header_line in build_conflict_header_lines(app, entry, theme) {
        push_full_width_line(&mut out, header_line, geom.inner_width, wrap_code);
    }

    let block_count = segments
        .iter()
        .filter(|seg| matches!(seg, ConflictSegment::Block(_)))
        .count();
    let active_block_idx = active_block_index(app, entry, block_count);
    let active_style = active_marker_style(theme);
    let inactive_style = inactive_marker_style(theme);

    let mut hunk_row_offsets = Vec::with_capacity(block_count);
    let mut next_block_idx = 0usize;

    for segment in segments {
        match segment {
            ConflictSegment::Context { lineno, body } => {
                let spans = highlight_code_spans(body, language, theme);
                let left_cell = ConflictSplitCell {
                    lineno: Some(*lineno),
                    sign: ' ',
                    sign_style: Style::default(),
                    spans: spans.clone(),
                };
                let right_cell = ConflictSplitCell {
                    lineno: Some(*lineno),
                    sign: ' ',
                    sign_style: Style::default(),
                    spans,
                };
                emit_conflict_split_rows(
                    &mut out,
                    Some(&left_cell),
                    Some(&right_cell),
                    geom,
                    wrap_code,
                    hscroll_cols,
                    theme,
                );
            }
            ConflictSegment::Block(block) => {
                hunk_row_offsets.push(u16::try_from(out.len()).unwrap_or(u16::MAX));
                let is_active = active_block_idx == Some(next_block_idx);
                next_block_idx = next_block_idx.saturating_add(1);
                let prefix = if is_active { "> " } else { "  " };
                let marker_style = if is_active {
                    active_style
                } else {
                    inactive_style
                };

                let open_line = Line::from(Span::styled(
                    format!("{prefix}{}", block.open_marker),
                    marker_style,
                ));
                push_full_width_line(&mut out, open_line, geom.inner_width, wrap_code);

                let total_rows = block.left_lines.len().max(block.right_lines.len());
                for idx in 0..total_rows {
                    let left_cell = block.left_lines.get(idx).map(|item| {
                        let (sign_style, spans) = if item.sign == '-' {
                            let base = deleted_base_style(theme);
                            (
                                base,
                                strip_leading_prefix_char(highlight_change_line(
                                    '-', &item.body, base, language, theme,
                                )),
                            )
                        } else {
                            (
                                Style::default(),
                                highlight_code_spans(&item.body, language, theme),
                            )
                        };
                        ConflictSplitCell {
                            lineno: Some(item.lineno),
                            sign: item.sign,
                            sign_style,
                            spans,
                        }
                    });
                    let right_cell = block.right_lines.get(idx).map(|item| {
                        let (sign_style, spans) = if item.sign == '+' {
                            let base = added_base_style(theme);
                            (
                                base,
                                strip_leading_prefix_char(highlight_change_line(
                                    '+', &item.body, base, language, theme,
                                )),
                            )
                        } else {
                            (
                                Style::default(),
                                highlight_code_spans(&item.body, language, theme),
                            )
                        };
                        ConflictSplitCell {
                            lineno: Some(item.lineno),
                            sign: item.sign,
                            sign_style,
                            spans,
                        }
                    });
                    emit_conflict_split_rows(
                        &mut out,
                        left_cell.as_ref(),
                        right_cell.as_ref(),
                        geom,
                        wrap_code,
                        hscroll_cols,
                        theme,
                    );
                }

                if let Some(base_marker) = &block.base_marker {
                    let base_hdr = Line::from(Span::styled(base_marker.clone(), marker_style));
                    push_full_width_line(&mut out, base_hdr, geom.inner_width, wrap_code);
                    for base_line in &block.base_lines {
                        let styled = Line::from(highlight_code_spans(base_line, language, theme));
                        push_full_width_line(&mut out, styled, geom.inner_width, wrap_code);
                    }
                }

                let close_line = Line::from(Span::styled(block.close_marker.clone(), marker_style));
                push_full_width_line(&mut out, close_line, geom.inner_width, wrap_code);
            }
        }
    }

    ProjectedConflict {
        lines: out,
        hunk_row_offsets,
        effective_layout: EffectiveConflictLayout::SideBySide,
        paragraph_wrap: false,
        paragraph_hscroll: 0,
    }
}

fn emit_conflict_split_rows(
    out: &mut Vec<Line<'static>>,
    left: Option<&ConflictSplitCell>,
    right: Option<&ConflictSplitCell>,
    geom: SplitGeometry,
    wrap_code: bool,
    hscroll_cols: usize,
    theme: &Theme,
) {
    let divider_style = Style::default().fg(theme.border_unfocused);
    if !wrap_code {
        let mut row_spans = Vec::new();
        push_conflict_side(
            &mut row_spans,
            left,
            geom.gutter_width,
            geom.left_content_width,
            geom.left_total_width(),
            hscroll_cols,
            theme,
        );
        row_spans.push(Span::styled(DIVIDER, divider_style));
        push_conflict_side(
            &mut row_spans,
            right,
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

fn push_conflict_side(
    out: &mut Vec<Span<'static>>,
    cell: Option<&ConflictSplitCell>,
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
        cell.lineno,
        cell.sign,
        cell.sign_style,
        gutter_width,
        theme,
    );
    let (sliced, rendered_w) = slice_spans_hscroll(&cell.spans, hscroll_cols, content_width);
    out.extend(sliced);
    pad_to_width(out, rendered_w, content_width);
}
