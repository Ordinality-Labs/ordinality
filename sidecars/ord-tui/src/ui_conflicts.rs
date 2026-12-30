//! Split-view renderer for `Tab::Conflicts` backed by `ord resolve --list` and `--show` JSON.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::model::ResolveShowEntry;
use crate::sanitize::{sanitize_code_line, sanitize_display};
use crate::ui::{format_list_title, pane_block};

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
        .filter(|(_, line)| line.starts_with("<<<<<<<") || line.starts_with("%%%%%%%"))
        .map(|(idx, _)| header_lines.saturating_add(idx).min(usize::from(u16::MAX)) as u16)
        .collect()
}

pub(crate) fn render_conflicts(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(area);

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
            Style::default().fg(Color::Green),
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
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(sanitize_display(&c.path)),
                    Span::styled(
                        format!(
                            " (origin: {}{hunk_tag}; {sides_summary}){multi_tag}{mod_tag}",
                            sanitize_display(c.origin.as_deref().unwrap_or("-")),
                        ),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]))
            })
            .collect()
    };

    let mut list_state = ListState::default();
    if !filtered.is_empty() {
        list_state.select(Some(app.conflict_selected));
    }
    let title = format_list_title(
        "Active Conflicts (h: Take Hunk, t: Take File, m: Mark Resolved, n/N: Hunk)",
        filter,
        filtered.len(),
        app.conflicts.conflicts.len(),
    );
    let list = List::new(items)
        .block(pane_block(title, app.focused_pane == PaneFocus::Left))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, panes[0], &mut list_state);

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
                .fg(Color::Cyan)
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
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )));
            let active_idx = app
                .conflict_hunk_selected
                .min(entry.hunks.len().saturating_sub(1));
            for (idx, h) in entry.hunks.iter().enumerate() {
                let marker = if idx == active_idx { ">" } else { " " };
                let style = if idx == active_idx {
                    Style::default()
                        .fg(Color::Yellow)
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
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        if entry.preview.trim().is_empty() {
            preview_lines.push(Line::from(Span::styled(
                "  (no inline preview available)",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            for raw_line in entry.preview.lines() {
                let style = if raw_line.starts_with("<<<<<<<")
                    || raw_line.starts_with("|||||||")
                    || raw_line.starts_with("=======")
                    || raw_line.starts_with(">>>>>>>")
                    || raw_line.starts_with("%%%%%%%")
                    || raw_line.starts_with("+++++++")
                    || raw_line.starts_with("-------")
                {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else if raw_line.starts_with('+') {
                    Style::default().fg(Color::Green)
                } else if raw_line.starts_with('-') {
                    Style::default().fg(Color::Red)
                } else {
                    Style::default()
                };
                preview_lines.push(Line::from(Span::styled(
                    sanitize_code_line(raw_line),
                    style,
                )));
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

    let preview_title = if app.is_conflict_preview_loading() {
        " Conflict Preview [Loading...] "
    } else {
        " Conflict Preview "
    };
    let preview = Paragraph::new(preview_lines)
        .block(pane_block(
            preview_title,
            app.focused_pane == PaneFocus::Right,
        ))
        .wrap(Wrap { trim: false })
        .scroll((app.conflict_scroll, 0));
    frame.render_widget(preview, panes[1]);
}
