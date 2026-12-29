//! Operation Log tab renderer (`Tab::OpLog`) for `ord-tui`.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::model::short_id;
use crate::sanitize::sanitize_display;
use crate::ui::{format_list_title, pane_block};

/// Renders the `Tab::OpLog` split view (operation list on the left, `ord op show` on the right).
pub(crate) fn render_op_log(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(area);

    let filtered = app.filtered_op_log_indices();
    let total = app.op_log.operations.len();
    let title = format_list_title(
        "Operation Log (Enter/R: dry-run restore)",
        app.filter_for(Tab::OpLog),
        filtered.len(),
        total,
    );

    if app.tab_states[Tab::OpLog.index()] == TabLoadState::Loading && total == 0 {
        let loading = Paragraph::new("Loading operation log from `ord op log --json`...")
            .block(pane_block(title, app.focused_pane == PaneFocus::Left));
        frame.render_widget(loading, chunks[0]);
    } else if filtered.is_empty() {
        let msg = if total == 0 {
            "No operations recorded."
        } else {
            "No operations match the active filter."
        };
        let empty =
            Paragraph::new(msg).block(pane_block(title, app.focused_pane == PaneFocus::Left));
        frame.render_widget(empty, chunks[0]);
    } else {
        let items: Vec<ListItem<'_>> = filtered
            .iter()
            .filter_map(|&idx| app.op_log.operations.get(idx))
            .map(|op| {
                let undone_tag = if op.undone { " [undone]" } else { "" };
                let style = if op.undone {
                    Style::default().fg(Color::DarkGray)
                } else {
                    Style::default()
                };
                let line = Line::from(vec![
                    Span::styled(
                        format!("#{} ", op.position),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(
                        format!("{} ", short_id(&op.op_id, 10)),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::styled(
                        sanitize_display(&op.op_type).into_owned(),
                        style.add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(undone_tag, Style::default().fg(Color::DarkGray)),
                ]);
                ListItem::new(line)
            })
            .collect();

        let mut list_state = ListState::default();
        list_state.select(Some(app.op_log_selected));
        let list = List::new(items)
            .block(pane_block(title, app.focused_pane == PaneFocus::Left))
            .highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            );
        frame.render_stateful_widget(list, chunks[0], &mut list_state);
    }

    let detail_title = if app.is_op_detail_loading() {
        " Operation Details [Loading...] "
    } else {
        " Operation Details (`ord op show --stat`) "
    };

    let detail_lines: Vec<Line<'_>> = match &app.op_detail {
        Some(detail) => {
            let mut lines = vec![
                Line::from(vec![
                    Span::styled("Op ID:     ", Style::default().fg(Color::Cyan)),
                    Span::raw(sanitize_display(&detail.op_id).into_owned()),
                ]),
                Line::from(vec![
                    Span::styled("Type:      ", Style::default().fg(Color::Cyan)),
                    Span::raw(sanitize_display(&detail.op_type).into_owned()),
                ]),
                Line::from(vec![
                    Span::styled("Timestamp: ", Style::default().fg(Color::Cyan)),
                    Span::raw(sanitize_display(&detail.timestamp).into_owned()),
                ]),
                Line::from(vec![
                    Span::styled("Signer:    ", Style::default().fg(Color::Cyan)),
                    Span::raw(sanitize_display(&detail.signer).into_owned()),
                ]),
                Line::from(vec![
                    Span::styled("Status:    ", Style::default().fg(Color::Cyan)),
                    Span::raw(if detail.undone { "undone" } else { "active" }),
                ]),
            ];
            if let Some(run_id) = detail.agent_run.as_deref() {
                lines.push(Line::from(vec![
                    Span::styled("Agent Run: ", Style::default().fg(Color::Cyan)),
                    Span::raw(sanitize_display(run_id).into_owned()),
                ]));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "Working Copy: {} -> {} (changed={})",
                    detail
                        .working_copy
                        .before
                        .as_deref()
                        .map(|s| short_id(s, 10))
                        .unwrap_or("-"),
                    short_id(&detail.working_copy.after, 10),
                    detail.working_copy.changed
                ),
                Style::default().fg(Color::Yellow),
            )));
            if !detail.branches.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Branches:",
                    Style::default().add_modifier(Modifier::BOLD),
                )));
                for b in &detail.branches {
                    lines.push(Line::from(format!(
                        "  - [{}] {}",
                        sanitize_display(&b.status),
                        sanitize_display(&b.name)
                    )));
                }
            }
            if !detail.created_revisions.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Created Revisions:",
                    Style::default().add_modifier(Modifier::BOLD),
                )));
                for rev in &detail.created_revisions {
                    let first_line = rev.description.lines().next().unwrap_or("(no description)");
                    lines.push(Line::from(format!(
                        "  - {} ({}) {}",
                        short_id(&rev.change_id, 8),
                        short_id(&rev.revision, 8),
                        sanitize_display(first_line)
                    )));
                }
            }
            if !detail.stat.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Changed Files:",
                    Style::default().add_modifier(Modifier::BOLD),
                )));
                for f in &detail.stat {
                    let counts = if f.binary {
                        "binary".to_owned()
                    } else {
                        format!(
                            "+{} -{}",
                            f.insertions.unwrap_or(0),
                            f.deletions.unwrap_or(0)
                        )
                    };
                    lines.push(Line::from(format!(
                        "  - [{}] {} ({counts})",
                        sanitize_display(&f.status),
                        sanitize_display(&f.path)
                    )));
                }
            }
            lines
        }
        None => vec![Line::from(
            "Select an operation to inspect details, or press Enter/R to preview `ord op restore --dry-run`.",
        )],
    };

    let detail_widget = Paragraph::new(detail_lines)
        .block(pane_block(
            detail_title,
            app.focused_pane == PaneFocus::Right,
        ))
        .scroll((app.op_detail_scroll, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(detail_widget, chunks[1]);
}
