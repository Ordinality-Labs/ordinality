//! Split-view renderer for `Tab::Conflicts` backed by `ord resolve --list` and `--show` JSON.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::ListItem;
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::model::ResolveShowEntry;
use crate::sanitize::{sanitize_code_line, sanitize_display};
use crate::ui::{
    format_list_title, pane_block, record_split_panes, render_detail_paragraph, render_tab_list,
};
use crate::ui_modals::wrapped_lines_rows;

fn is_conflict_block_start(line: &str) -> bool {
    line.starts_with("<<<<<<<") || line.starts_with("%%%%%%%")
}

fn is_conflict_marker_line(line: &str) -> bool {
    is_conflict_block_start(line)
        || line.starts_with("|||||||")
        || line.starts_with("=======")
        || line.starts_with(">>>>>>>")
        || line.starts_with("+++++++")
        || line.starts_with("-------")
}

/// Number of metadata header lines rendered above `entry.preview` in
/// [`render_conflicts`].
pub(crate) fn conflict_preview_header_line_count(entry: &ResolveShowEntry) -> usize {
    let hunks_section = if entry.hunks.is_empty() {
        0
    } else {
        2 + entry.hunks.len()
    };
    10 + entry.sides.len().max(1) + hunks_section
}

/// Returns the 0-based line indices of conflict marker block starts
/// (`<<<<<<<` or `%%%%%%%`) in the conflict preview pane, accounting for the
/// metadata header lines rendered above `entry.preview`.
pub(crate) fn conflict_block_offsets(entry: &ResolveShowEntry) -> Vec<u16> {
    if entry.preview.trim().is_empty() {
        return Vec::new();
    }
    let header_lines = conflict_preview_header_line_count(entry);
    entry
        .preview
        .lines()
        .enumerate()
        .filter(|(_, line)| is_conflict_block_start(line))
        .map(|(idx, _)| header_lines.saturating_add(idx).min(usize::from(u16::MAX)) as u16)
        .collect()
}

/// Returns the 0-based wrapped visual row offsets of conflict marker block
/// starts (`<<<<<<<` or `%%%%%%%`) in the conflict preview pane for
/// `inner_width`, accounting for wrapped metadata header and preview lines.
pub(crate) fn conflict_block_wrapped_offsets(app: &App, inner_width: u16) -> Vec<u16> {
    let Some(entry) = app.conflict_preview.as_ref() else {
        return Vec::new();
    };
    if entry.preview.trim().is_empty() {
        return Vec::new();
    }
    let width = inner_width.max(1);
    let preview_lines = build_conflict_preview_lines(app, &app.theme);
    let header_lines = conflict_preview_header_line_count(entry);
    let mut offsets = Vec::new();
    let mut visual_row = 0usize;
    let mut cursor = 0usize;
    for (idx, raw_line) in entry.preview.lines().enumerate() {
        if is_conflict_block_start(raw_line) {
            let line_idx = header_lines.saturating_add(idx).min(preview_lines.len());
            if line_idx > cursor {
                visual_row = visual_row
                    .saturating_add(wrapped_lines_rows(&preview_lines[cursor..line_idx], width));
                cursor = line_idx;
            }
            offsets.push(visual_row.min(usize::from(u16::MAX)) as u16);
        }
    }
    offsets
}

pub(crate) fn render_conflicts(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(area);
    record_split_panes(app, panes[0], Some(panes[1]));

    let filtered = app.filtered_conflict_indices();
    let filter = app.filter_for(Tab::Conflicts);
    let items: Vec<ListItem<'_>> = if app.conflicts.conflicts.is_empty() {
        let msg = if app.tab_states[Tab::Conflicts.index()] == TabLoadState::Loading {
            "Loading active conflicts..."
        } else {
            "No active conflicts in working copy."
        };
        vec![ListItem::new(Span::styled(
            msg,
            Style::default().fg(theme.success),
        ))]
    } else if filtered.is_empty() {
        vec![ListItem::new("No matching conflicts.")]
    } else {
        filtered
            .iter()
            .map(|&idx| {
                let c = &app.conflicts.conflicts[idx];
                let mod_tag = if c.modified_on_disk {
                    " [modified on disk]"
                } else {
                    ""
                };
                let multi_tag = if c.multi_sided { " [multi-sided]" } else { "" };
                let hunk_tag = match c.hunk_count {
                    Some(1) => ", 1 hunk".to_owned(),
                    Some(n) => format!(", {n} hunks"),
                    None => String::new(),
                };
                let sides_summary = if c.sides.is_empty() {
                    "-".to_owned()
                } else {
                    c.sides
                        .iter()
                        .map(|s| {
                            format!(
                                "{}: {}",
                                sanitize_display(&s.label),
                                sanitize_display(&s.display_summary())
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", sanitize_display(&c.kind)),
                        Style::default()
                            .fg(theme.error)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(sanitize_display(&c.path)),
                    Span::styled(
                        format!(
                            " (origin: {}{hunk_tag}; {sides_summary}){multi_tag}{mod_tag}",
                            sanitize_display(c.origin.as_deref().unwrap_or("-")),
                        ),
                        Style::default().fg(theme.muted),
                    ),
                ]))
            })
            .collect()
    };

    let title = format_list_title(
        "Active Conflicts (h: Take Hunk, t: Take File, m: Mark Resolved, n/N: Hunk)",
        filter,
        filtered.len(),
        app.conflicts.conflicts.len(),
    );
    render_tab_list(
        frame,
        app,
        Tab::Conflicts,
        panes[0],
        items,
        (!filtered.is_empty()).then_some(app.conflict_selected),
        pane_block(title, app.focused_pane == PaneFocus::Left, theme),
    );

    let preview_lines = build_conflict_preview_lines(app, theme);

    let preview_title = if app.is_conflict_preview_loading() {
        " Conflict Preview [Loading...] "
    } else {
        " Conflict Preview "
    };
    render_detail_paragraph(
        frame,
        app,
        PaneFocus::Right,
        panes[1],
        preview_title,
        preview_lines,
        app.conflict_scroll,
        Some(app.pane_search(Tab::Conflicts)),
    );
}

/// Builds all sanitized lines for the `Tab::Conflicts` right-hand preview pane.
pub(crate) fn build_conflict_preview_lines<'a>(
    app: &'a App,
    theme: &crate::theme::Theme,
) -> Vec<Line<'a>> {
    let mut preview_lines = Vec::new();
    if let Some(entry) = &app.conflict_preview {
        preview_lines.push(Line::from(format!(
            "Path:       {}",
            sanitize_display(&entry.path)
        )));
        preview_lines.push(Line::from(format!(
            "Kind:       {}",
            sanitize_display(&entry.kind)
        )));
        preview_lines.push(Line::from(format!(
            "Origin:     {}",
            sanitize_display(entry.origin.as_deref().unwrap_or("-"))
        )));
        preview_lines.push(Line::from(format!(
            "Hunks:      {}",
            entry
                .hunk_count
                .map_or_else(|| "-".to_owned(), |n| n.to_string())
        )));
        preview_lines.push(Line::from(format!(
            "On Disk:    {}",
            if entry.modified_on_disk {
                "modified"
            } else {
                "unchanged"
            }
        )));
        preview_lines.push(Line::from(format!(
            "Multi-side: {}",
            if entry.multi_sided { "yes" } else { "no" }
        )));
        preview_lines.push(Line::from(""));
        preview_lines.push(Line::from(Span::styled(
            "Sides:",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        if entry.sides.is_empty() {
            preview_lines.push(Line::from("  (no side summaries)"));
        } else {
            for s in &entry.sides {
                preview_lines.push(Line::from(format!(
                    "  - [{}] {}: {}",
                    sanitize_display(&s.role),
                    sanitize_display(&s.label),
                    sanitize_display(&s.display_summary())
                )));
            }
        }
        if !entry.hunks.is_empty() {
            preview_lines.push(Line::from(""));
            preview_lines.push(Line::from(Span::styled(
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
                preview_lines.push(Line::from(Span::styled(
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
        preview_lines.push(Line::from(""));
        preview_lines.push(Line::from(Span::styled(
            "Preview:",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        if entry.preview.trim().is_empty() {
            preview_lines.push(Line::from(Span::styled(
                "  (no inline preview available)",
                Style::default().fg(theme.muted),
            )));
        } else {
            let block_count = entry
                .preview
                .lines()
                .filter(|line| is_conflict_block_start(line))
                .count();
            let active_block_idx = if block_count == 0 {
                None
            } else if !entry.hunks.is_empty() {
                let clamped_hunk = app
                    .conflict_hunk_selected
                    .min(entry.hunks.len().saturating_sub(1));
                (clamped_hunk < block_count).then_some(clamped_hunk)
            } else {
                Some(app.conflict_hunk_selected.min(block_count - 1))
            };
            let active_marker_style = Style::default()
                .fg(theme.warning)
                .bg(theme.diff_hunk_focused_bg)
                .add_modifier(Modifier::BOLD);
            let inactive_marker_style = Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD);
            let mut next_block_idx = 0usize;
            let mut in_active_block = false;
            for raw_line in entry.preview.lines() {
                if is_conflict_block_start(raw_line) {
                    in_active_block = active_block_idx == Some(next_block_idx);
                    next_block_idx = next_block_idx.saturating_add(1);
                    let prefix = if in_active_block { "> " } else { "  " };
                    let style = if in_active_block {
                        active_marker_style
                    } else {
                        inactive_marker_style
                    };
                    preview_lines.push(Line::from(Span::styled(
                        format!("{prefix}{}", sanitize_code_line(raw_line)),
                        style,
                    )));
                    continue;
                }
                let style = if is_conflict_marker_line(raw_line) {
                    if in_active_block {
                        active_marker_style
                    } else {
                        inactive_marker_style
                    }
                } else if raw_line.starts_with('+') {
                    Style::default().fg(theme.diff_added)
                } else if raw_line.starts_with('-') {
                    Style::default().fg(theme.diff_deleted)
                } else {
                    Style::default()
                };
                preview_lines.push(Line::from(Span::styled(
                    sanitize_code_line(raw_line),
                    style,
                )));
                if raw_line.starts_with(">>>>>>>") {
                    in_active_block = false;
                }
            }
        }
    } else if app.is_conflict_preview_loading() {
        preview_lines.push(Line::from("Loading conflict preview..."));
    } else if app.selected_conflict().is_none() {
        preview_lines.push(Line::from("No active conflict selected."));
    } else {
        preview_lines.push(Line::from(
            "Select a conflict or press Enter to load preview.",
        ));
    }
    preview_lines
}
