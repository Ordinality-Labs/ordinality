//! Ratatui renderer for the `0:Workspaces` live supervision tab in `ord-tui`.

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

pub(crate) fn render_workspaces(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(area);
    record_split_panes(app, panes[0], Some(panes[1]));

    let filtered = app.filtered_workspace_indices();
    let filter = app.filter_for(Tab::Workspaces);
    let items: Vec<ListItem<'_>> = if app.workspaces.workspaces.is_empty() {
        let msg = if app.tab_states[Tab::Workspaces.index()] == TabLoadState::Loading {
            "Loading workspace status..."
        } else {
            "No registered workspaces found."
        };
        vec![ListItem::new(Span::styled(
            msg,
            Style::default().fg(theme.muted),
        ))]
    } else if filtered.is_empty() {
        vec![ListItem::new(Span::styled(
            "No matching workspaces",
            Style::default().fg(theme.muted),
        ))]
    } else {
        filtered
            .iter()
            .map(|&idx| {
                let ws = &app.workspaces.workspaces[idx];
                let mut spans = vec![
                    Span::styled(
                        if ws.current { "* " } else { "  " },
                        Style::default()
                            .fg(theme.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        sanitize_display(&ws.name).into_owned(),
                        Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
                    ),
                ];
                if !ws.available {
                    spans.push(Span::styled(
                        " [UNAVAILABLE]",
                        Style::default()
                            .fg(theme.error)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                if let Some(first_run) = ws.active_runs.first() {
                    let badge = if ws.active_runs.len() > 1 {
                        format!(
                            " [RUN {}+{}]",
                            sanitize_display(short_id(first_run, 8)),
                            ws.active_runs.len() - 1
                        )
                    } else {
                        format!(" [RUN {}]", sanitize_display(short_id(first_run, 8)))
                    };
                    spans.push(Span::styled(
                        badge,
                        Style::default()
                            .fg(theme.success)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                if ws.available && ws.dirty_count > 0 {
                    spans.push(Span::styled(
                        format!(" [dirty:{}]", ws.dirty_count),
                        Style::default().fg(theme.warning),
                    ));
                }
                if ws.out_of_scope_count > 0 {
                    spans.push(Span::styled(
                        format!(" [OOS:{}]", ws.out_of_scope_count),
                        Style::default()
                            .fg(theme.error)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                if ws.has_conflict {
                    spans.push(Span::styled(
                        " [CONFLICT]",
                        Style::default()
                            .fg(theme.error)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                if ws.stale {
                    spans.push(Span::styled(" [STALE]", Style::default().fg(theme.warning)));
                }
                ListItem::new(Line::from(spans))
            })
            .collect()
    };

    let list_title = format_list_title(
        "Workspaces (n:Add R:Rename x:Remove D:Forget P:Prune U:UpdateStale w:Watch)",
        filter,
        filtered.len(),
        app.workspaces.workspaces.len(),
    );
    render_tab_list(
        frame,
        app,
        Tab::Workspaces,
        panes[0],
        items,
        (!filtered.is_empty()).then_some(app.workspace_selected),
        pane_block(list_title, app.focused_pane == PaneFocus::Left, theme),
    );

    let scope_label = if app.watch_filter_selected {
        app.selected_workspace()
            .map(|w| format!("Workspace: {}", sanitize_display(&w.name)))
            .unwrap_or_else(|| "Selected workspace".to_owned())
    } else {
        "All active runs".to_owned()
    };
    let live_badge = if app.watch_active { "LIVE" } else { "IDLE" };
    let right_title = format!(" Live Watch [{live_badge}] ({scope_label}) | c: Clear ");

    let lines = build_workspaces_detail_lines(app, theme);

    render_detail_paragraph(
        frame,
        app,
        PaneFocus::Right,
        panes[1],
        right_title,
        lines,
        app.watch_scroll,
        Some(app.pane_search(Tab::Workspaces)),
    );
}

/// Builds all sanitized lines for the `Tab::Workspaces` right-hand watch pane.
pub(crate) fn build_workspaces_detail_lines<'a>(
    app: &'a App,
    theme: &crate::theme::Theme,
) -> Vec<Line<'a>> {
    let mut lines: Vec<Line<'a>> = Vec::new();
    if let Some(ws) = app.selected_workspace()
        && !ws.available
        && let Some(reason) = &ws.unavailable_reason
    {
        lines.push(Line::from(vec![
            Span::styled(
                "Unavailable: ",
                Style::default()
                    .fg(theme.error)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(sanitize_display(reason)),
        ]));
        lines.push(Line::from(""));
    }

    if let Some(err) = &app.watch_error {
        lines.push(Line::from(vec![
            Span::styled(
                "Watch error: ",
                Style::default()
                    .fg(theme.error)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(sanitize_display(err)),
        ]));
        lines.push(Line::from(""));
    }

    let events = app.visible_watch_events();
    if events.is_empty() {
        let msg = if app.watch_active {
            "Watching for live agent file changes across workspaces..."
        } else {
            "No live watch events yet. Press `w` to start `ord agent watch --all` or `r` to refresh."
        };
        lines.push(Line::from(Span::styled(
            msg,
            Style::default().fg(theme.muted),
        )));
    } else {
        for ev in events {
            let run_pfx = sanitize_display(short_id(&ev.run_id, 8)).into_owned();
            let ws_name = if ev.workspace.is_empty() {
                "default".to_owned()
            } else {
                sanitize_display(&ev.workspace).into_owned()
            };
            match ev.event.as_str() {
                "unavailable" => {
                    let reason = ev
                        .unavailable_reason
                        .as_deref()
                        .unwrap_or("workspace unavailable");
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("[{run_pfx} {ws_name}] "),
                            Style::default().fg(theme.accent),
                        ),
                        Span::styled(
                            "UNAVAILABLE ",
                            Style::default()
                                .fg(theme.error)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(sanitize_display(reason)),
                    ]));
                }
                "ended" => {
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("[{run_pfx} {ws_name}] "),
                            Style::default().fg(theme.accent),
                        ),
                        Span::styled(
                            format!("run {}", sanitize_display(&ev.status)),
                            Style::default().fg(theme.muted),
                        ),
                    ]));
                }
                _ => {
                    for f in &ev.files {
                        let (code, color) = match f.action.as_str() {
                            "added" => ("A", theme.diff_added),
                            "deleted" => ("D", theme.diff_deleted),
                            _ => ("M", theme.warning),
                        };
                        let mut spans = vec![
                            Span::styled(
                                format!("[{run_pfx} {ws_name}] "),
                                Style::default().fg(theme.accent),
                            ),
                            Span::styled(
                                format!("{code} "),
                                Style::default().fg(color).add_modifier(Modifier::BOLD),
                            ),
                            Span::raw(sanitize_display(&f.path)),
                        ];
                        if f.out_of_scope || !f.in_scope {
                            spans.push(Span::styled(
                                " [OUT OF SCOPE]",
                                Style::default()
                                    .fg(theme.error)
                                    .add_modifier(Modifier::BOLD),
                            ));
                        }
                        lines.push(Line::from(spans));
                    }
                    for path in &ev.reverted {
                        lines.push(Line::from(vec![
                            Span::styled(
                                format!("[{run_pfx} {ws_name}] "),
                                Style::default().fg(theme.accent),
                            ),
                            Span::styled("R ", Style::default().fg(theme.muted)),
                            Span::styled(
                                format!("{} (reverted)", sanitize_display(path)),
                                Style::default().fg(theme.muted),
                            ),
                        ]));
                    }
                }
            }
        }
    }
    lines
}
