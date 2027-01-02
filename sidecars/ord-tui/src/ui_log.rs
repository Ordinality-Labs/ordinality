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
use crate::ui_detail_lines::build_log_detail_lines;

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
            .enumerate()
            .map(|(vis_idx, &i)| {
                let rev = &app.log.revisions[i];
                let mut spans = Vec::new();
                if let Some(sel) = &app.log_target_select {
                    if rev.revision == sel.source_revision {
                        spans.push(Span::styled(
                            "[SRC] ",
                            Style::default()
                                .fg(theme.warning)
                                .add_modifier(Modifier::BOLD),
                        ));
                    } else if vis_idx == sel.target_index {
                        spans.push(Span::styled(
                            "[DST->] ",
                            Style::default()
                                .fg(theme.success)
                                .add_modifier(Modifier::BOLD),
                        ));
                    }
                }
                spans.extend(build_log_row_spans(
                    rev,
                    app.log_graph_prefixes.get(i),
                    theme,
                ));
                ListItem::new(Line::from(spans))
            })
            .collect()
    };

    let base_title = if let Some(sel) = &app.log_target_select {
        let enter_label = match sel.op {
            crate::app_commands::LogTargetOp::Compare => "Diff",
            crate::app_commands::LogTargetOp::Squash | crate::app_commands::LogTargetOp::Rebase => {
                "Preview"
            }
        };
        format!(
            "Select {} Target for {} (j/k: Move, Enter: {enter_label}, m: Manual revset, Esc: Cancel)",
            sel.op.label(),
            sanitize_display(short_id(&sel.source_revision, 8))
        )
    } else {
        match &app.log_revset {
            Some(expr) => format!(
                "Revision Graph [revset: {}] (Esc: Reset, /: Revset, @: WC, !: Conflict, b: Ref, f: Filter, d: Describe, m: Compare)",
                sanitize_display(expr)
            ),
            None => {
                "Revision Graph (/: Revset, @: WC, !: Conflict, b: Ref, f: Filter, d: Describe, m: Compare, S: Squash, R: Rebase)"
                    .to_owned()
            }
        }
    };
    let list_title =
        format_list_title(&base_title, filter, filtered.len(), app.log.revisions.len());
    let selected_idx = app
        .log_target_select
        .as_ref()
        .map(|sel| sel.target_index)
        .unwrap_or(app.log_selected);
    render_tab_list(
        frame,
        app,
        Tab::Log,
        panes[0],
        items,
        (!filtered.is_empty()).then_some(selected_idx),
        pane_block(list_title, app.focused_pane == PaneFocus::Left, theme),
    );

    let detail_lines = build_log_detail_lines(app, theme);
    render_detail_paragraph(
        frame,
        app,
        PaneFocus::Right,
        panes[1],
        " Revision Details ",
        detail_lines,
        app.log_scroll,
        Some(app.pane_search(Tab::Log)),
    );
}
