//! Operation Log (`Tab::Oplog`) split-pane renderer for `ord-tui`.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::ListItem;
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::model::short_id;
use crate::sanitize::sanitize_display;
use crate::ui::{
    format_list_title, pane_block, record_split_panes, render_detail_paragraph, render_tab_list,
};

pub(crate) fn render_oplog(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(area);
    record_split_panes(app, panes[0], Some(panes[1]));

    let filtered = app.filtered_oplog_indices();
    let filter = app.filter_for(Tab::Oplog);
    let items: Vec<ListItem<'_>> = if app.oplog.operations.is_empty() {
        let msg = if app.tab_states[Tab::Oplog.index()] == TabLoadState::Loading {
            "Loading operation log..."
        } else {
            "No operations recorded in this repository."
        };
        vec![ListItem::new(msg)]
    } else if filtered.is_empty() {
        vec![ListItem::new("No matching operations.")]
    } else {
        filtered
            .iter()
            .enumerate()
            .map(|(vis_idx, &idx)| {
                let op = &app.oplog.operations[idx];
                let undone = if op.undone { " [undone]" } else { "" };
                let workload = op
                    .workload
                    .as_deref()
                    .map(|w| format!(" ({})", sanitize_display(w)))
                    .unwrap_or_default();
                let mut spans = Vec::new();
                if let Some(sel) = &app.oplog_target_select {
                    if op.op_id == sel.source_op_id {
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
                spans.extend([
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&op.op_id, 10))),
                        Style::default()
                            .fg(theme.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("[{}] ", sanitize_display(&op.op_type)),
                        Style::default().fg(theme.warning),
                    ),
                    Span::styled(
                        format!("{} ", sanitize_display(&op.timestamp)),
                        Style::default().fg(theme.muted),
                    ),
                    Span::raw(format!(
                        "{}{workload}{undone}",
                        sanitize_display(&op.signer)
                    )),
                ]);
                ListItem::new(Line::from(spans))
            })
            .collect()
    };

    let base_title = if let Some(sel) = &app.oplog_target_select {
        format!(
            "Select Compare Target for op {} (j/k: Move, Enter: Diff, Esc: Cancel)",
            sanitize_display(short_id(&sel.source_op_id, 10))
        )
    } else {
        "Operation Log (Enter/R: Restore, d: Show, D: Diff @, m: Compare)".to_owned()
    };
    let list_title = format_list_title(
        &base_title,
        filter,
        filtered.len(),
        app.oplog.operations.len(),
    );
    let selected_idx = app
        .oplog_target_select
        .as_ref()
        .map(|sel| sel.target_index)
        .unwrap_or(app.oplog_selected);
    render_tab_list(
        frame,
        app,
        Tab::Oplog,
        panes[0],
        items,
        (!filtered.is_empty()).then_some(selected_idx),
        pane_block(list_title, app.focused_pane == PaneFocus::Left, theme),
    );

    let detail_lines = build_oplog_detail_lines(app, theme);

    let detail_title = if app.is_oplog_detail_loading() {
        " Operation Details [Loading...] "
    } else {
        " Operation Details "
    };
    render_detail_paragraph(
        frame,
        app,
        PaneFocus::Right,
        panes[1],
        detail_title,
        detail_lines,
        app.oplog_scroll,
        Some(app.pane_search(Tab::Oplog)),
    );
}

/// Builds all sanitized lines for the `Tab::Oplog` right-hand detail pane.
pub(crate) fn build_oplog_detail_lines<'a>(
    app: &'a App,
    theme: &crate::theme::Theme,
) -> Vec<Line<'a>> {
    let mut detail_lines = Vec::new();
    if let Some(detail) = &app.oplog_detail {
        let entry = &detail.entry;
        detail_lines.push(Line::from(vec![
            Span::styled("Op ID:      ", Style::default().fg(theme.accent)),
            Span::raw(sanitize_display(&entry.op_id)),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled("Type:       ", Style::default().fg(theme.accent)),
            Span::raw(format!(
                "{} (pos #{})",
                sanitize_display(&entry.op_type),
                entry.position
            )),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled("Timestamp:  ", Style::default().fg(theme.accent)),
            Span::raw(sanitize_display(&entry.timestamp)),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled("Signer:     ", Style::default().fg(theme.accent)),
            Span::raw(sanitize_display(&entry.signer)),
        ]));
        if let Some(workload) = entry.workload.as_deref() {
            detail_lines.push(Line::from(vec![
                Span::styled("Workload:   ", Style::default().fg(theme.accent)),
                Span::raw(sanitize_display(workload)),
            ]));
        }
        if let Some(run) = entry.agent_run.as_deref() {
            detail_lines.push(Line::from(vec![
                Span::styled("Agent Run:  ", Style::default().fg(theme.warning)),
                Span::raw(sanitize_display(short_id(run, 12))),
            ]));
        }
        detail_lines.push(Line::from(vec![
            Span::styled("Undone:     ", Style::default().fg(theme.accent)),
            Span::raw(entry.undone.to_string()),
        ]));

        detail_lines.push(Line::from(""));
        detail_lines.push(Line::from(Span::styled(
            "Working Copy Delta:",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        let wc_before = detail
            .working_copy
            .before
            .as_deref()
            .map(|b| sanitize_display(short_id(b, 12)))
            .unwrap_or(std::borrow::Cow::Borrowed("(none)"));
        let wc_after = sanitize_display(short_id(&detail.working_copy.after, 12));
        let wc_state = if detail.working_copy.changed {
            "changed"
        } else {
            "unchanged"
        };
        detail_lines.push(Line::from(format!(
            "  {wc_before} -> {wc_after} ({wc_state})"
        )));

        detail_lines.push(Line::from(""));
        detail_lines.push(Line::from(Span::styled(
            "Created Revisions:",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        if detail.created_revisions.is_empty() {
            detail_lines.push(Line::from("  (none)"));
        } else {
            for rev in &detail.created_revisions {
                let first_line = if rev.description.is_empty() {
                    "(no description)"
                } else {
                    rev.description.lines().next().unwrap_or("")
                };
                detail_lines.push(Line::from(format!(
                    "  {} {} {}",
                    sanitize_display(short_id(&rev.change_id, 8)),
                    sanitize_display(short_id(&rev.revision, 8)),
                    sanitize_display(first_line)
                )));
            }
        }

        detail_lines.push(Line::from(""));
        detail_lines.push(Line::from(Span::styled(
            "Branch Deltas:",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        if detail.branches.is_empty() {
            detail_lines.push(Line::from("  (no branch changes)"));
        } else {
            for b in &detail.branches {
                let before = b
                    .before
                    .as_deref()
                    .map(|id| sanitize_display(short_id(id, 8)))
                    .unwrap_or(std::borrow::Cow::Borrowed("-"));
                let after = b
                    .after
                    .as_deref()
                    .map(|id| sanitize_display(short_id(id, 8)))
                    .unwrap_or(std::borrow::Cow::Borrowed("-"));
                detail_lines.push(Line::from(format!(
                    "  [{}] {}: {before} -> {after}",
                    sanitize_display(&b.status),
                    sanitize_display(&b.name)
                )));
            }
        }
    } else if app.is_oplog_detail_loading() {
        detail_lines.push(Line::from("Loading operation details..."));
    } else {
        detail_lines.push(Line::from("Select an operation to inspect details."));
    }
    detail_lines
}
