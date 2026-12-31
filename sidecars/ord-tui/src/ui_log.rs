//! Revision Log (`Tab::Log`) split-pane renderer with per-lane graph styles,
//! sanitized release tags, and agent-run badges.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::ListItem;
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::graph::{GraphCell, GraphRow, NodeKind};
use crate::model::{short_id, LogRevision};
use crate::sanitize::sanitize_display;
use crate::theme::Theme;
use crate::ui::{
    format_list_title, pane_block, render_detail_paragraph, render_tab_list, split_horizontal,
};

fn graph_cell_span(cell: GraphCell, theme: &Theme) -> Span<'static> {
    match cell {
        GraphCell::Node {
            lane,
            kind,
            has_conflict,
        } => {
            let (glyph, color) = match kind {
                NodeKind::WorkingCopy if has_conflict => ("@ ", theme.error),
                NodeKind::WorkingCopy => ("@ ", theme.success),
                NodeKind::Conflicted => ("× ", theme.error),
                NodeKind::Agent => ("◆ ", theme.graph),
                NodeKind::Regular => ("○ ", theme.graph_lane_color(lane)),
            };
            Span::styled(
                glyph,
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            )
        }
        GraphCell::PassThrough { lane } => {
            Span::styled("│ ", Style::default().fg(theme.graph_lane_color(lane)))
        }
    }
}

pub(crate) fn build_log_row_spans<'a>(
    rev: &'a LogRevision,
    graph_row: Option<&GraphRow>,
    theme: &Theme,
) -> Vec<Span<'a>> {
    let mut spans = Vec::new();
    match graph_row {
        Some(row) if !row.cells.is_empty() => {
            for &cell in &row.cells {
                spans.push(graph_cell_span(cell, theme));
            }
        }
        _ => {
            spans.push(Span::styled(
                "○ ",
                Style::default()
                    .fg(theme.graph_lane_color(0))
                    .add_modifier(Modifier::BOLD),
            ));
        }
    }

    spans.push(Span::styled(
        format!("{} ", sanitize_display(short_id(&rev.change_id, 8))),
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    ));
    spans.push(Span::styled(
        format!("{} ", sanitize_display(short_id(&rev.revision, 8))),
        Style::default().fg(theme.revision_id),
    ));
    for b in &rev.branches {
        spans.push(Span::styled(
            format!("[{}] ", sanitize_display(b)),
            Style::default().fg(theme.success),
        ));
    }
    for tag in &rev.tags {
        spans.push(Span::styled(
            format!("[tag:{}] ", sanitize_display(tag)),
            Style::default().fg(theme.warning),
        ));
    }
    if rev.has_conflict {
        spans.push(Span::styled(
            "[CONFLICT] ",
            Style::default()
                .fg(theme.error)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if rev.agent_run.is_some() {
        spans.push(Span::styled(
            "[agent] ",
            Style::default()
                .fg(theme.graph)
                .add_modifier(Modifier::BOLD),
        ));
    }
    let desc = if rev.description.is_empty() {
        "(no description)"
    } else {
        rev.description.lines().next().unwrap_or("")
    };
    spans.push(Span::raw(sanitize_display(desc)));
    spans
}

pub(crate) fn render_log(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = split_horizontal(app, area, 60, 40);

    let filtered = app.filtered_log_indices();
    let filter = app.filter_for(Tab::Log);
    let items: Vec<ListItem<'_>> = if app.log.revisions.is_empty() {
        let msg = if app.tab_states[Tab::Log.index()] == TabLoadState::Loading {
            "Loading revision log..."
        } else {
            "No revisions found."
        };
        vec![ListItem::new(msg)]
    } else if filtered.is_empty() {
        vec![ListItem::new("No matching revisions.")]
    } else {
        filtered
            .iter()
            .map(|&i| {
                let rev = &app.log.revisions[i];
                let spans = build_log_row_spans(rev, app.log_graph_prefixes.get(i), theme);
                ListItem::new(Line::from(spans))
            })
            .collect()
    };

    let base_title = match &app.log_revset {
        Some(expr) => format!(
            "Revision Graph [revset: {}] (/: Revset, f: Filter, d: Describe, S: Squash, R: Rebase)",
            sanitize_display(expr)
        ),
        None => {
            "Revision Graph (/: Revset, f: Filter, d: Describe, S: Squash, R: Rebase)".to_owned()
        }
    };
    let list_title =
        format_list_title(&base_title, filter, filtered.len(), app.log.revisions.len());
    render_tab_list(
        frame,
        app,
        Tab::Log,
        panes[0],
        items,
        (!filtered.is_empty()).then_some(app.log_selected),
        pane_block(list_title, app.focused_pane == PaneFocus::Left, theme),
    );

    let mut detail_lines = Vec::new();
    if let Some(rev) = app.selected_log_revision() {
        detail_lines.push(Line::from(vec![
            Span::styled("Change ID: ", Style::default().fg(theme.accent)),
            Span::raw(sanitize_display(&rev.change_id)),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled("Revision:  ", Style::default().fg(theme.accent)),
            Span::raw(sanitize_display(&rev.revision)),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled("Signer:    ", Style::default().fg(theme.accent)),
            Span::raw(sanitize_display(&rev.signer)),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled("Timestamp: ", Style::default().fg(theme.accent)),
            Span::raw(sanitize_display(&rev.timestamp)),
        ]));
        if let Some(run) = &rev.agent_run {
            detail_lines.push(Line::from(vec![
                Span::styled("Agent Run: ", Style::default().fg(theme.warning)),
                Span::raw(sanitize_display(short_id(run, 12))),
            ]));
        }
        detail_lines.push(Line::from(""));
        if rev.description.is_empty() {
            detail_lines.push(Line::from("(no description)"));
        } else {
            for desc_line in rev.description.lines() {
                detail_lines.push(Line::from(sanitize_display(desc_line)));
            }
        }
    } else {
        detail_lines.push(Line::from("No revisions found."));
    }

    render_detail_paragraph(
        frame,
        panes[1],
        " Revision Details ",
        detail_lines,
        app.log_scroll,
        app.focused_pane == PaneFocus::Right,
        theme,
    );
}
