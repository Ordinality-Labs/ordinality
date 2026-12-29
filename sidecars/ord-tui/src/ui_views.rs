//! Per-tab pane renderers for `ord-tui`.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::model::short_id;
use crate::sanitize::{sanitize_code_line, sanitize_display};
use crate::ui::{format_list_title, pane_block};
pub(crate) use crate::ui_oplog::render_oplog;

pub(crate) fn render_status(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);

    let filtered = app.filtered_status_indices();
    let filter = app.filter_for(Tab::Status);
    let items: Vec<ListItem<'_>> = if app.status.changes.is_empty() {
        let msg = if app.tab_states[Tab::Status.index()] == TabLoadState::Loading {
            "Loading working copy status..."
        } else {
            "Working copy clean (no uncommitted file changes)"
        };
        vec![ListItem::new(Span::styled(
            msg,
            Style::default().fg(Color::DarkGray),
        ))]
    } else if filtered.is_empty() {
        vec![ListItem::new(Span::styled(
            "No matching changes",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        filtered
            .iter()
            .map(|&idx| {
                let c = &app.status.changes[idx];
                let (code, color) = match c.kind.as_str() {
                    "added" => ("A", Color::Green),
                    "deleted" => ("D", Color::Red),
                    "modified" => ("M", Color::Yellow),
                    _ => ("?", Color::Magenta),
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("{code} "),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(sanitize_display(&c.path)),
                ]))
            })
            .collect()
    };

    let mut list_state = ListState::default();
    if !filtered.is_empty() {
        list_state.select(Some(app.status_selected));
    }
    let list_title = format_list_title(
        "Working Copy (Enter: Diff, b: Blame, s: Save, x: Restore)",
        filter,
        filtered.len(),
        app.status.changes.len(),
    );
    let list = List::new(items)
        .block(pane_block(list_title, app.focused_pane == PaneFocus::Left))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, panes[0], &mut list_state);

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Change ID: ", Style::default().fg(Color::Cyan)),
            Span::raw(if app.status.working_copy.is_empty() {
                std::borrow::Cow::Borrowed("-")
            } else {
                sanitize_display(&app.status.working_copy)
            }),
        ]),
        Line::from(vec![
            Span::styled("Parent:    ", Style::default().fg(Color::Cyan)),
            Span::raw(sanitize_display(
                app.status.parent.as_deref().unwrap_or("(root)"),
            )),
        ]),
        Line::from(vec![
            Span::styled("Conflicts: ", Style::default().fg(Color::Cyan)),
            Span::styled(
                app.status.conflicts.len().to_string(),
                if app.status.conflicts.is_empty() {
                    Style::default().fg(Color::Green)
                } else {
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("Rescues:   ", Style::default().fg(Color::Cyan)),
            Span::raw(app.status.rescues.len().to_string()),
        ]),
    ];

    if let Some(git) = &app.status.git {
        let head_desc = match &git.head {
            Some(h) => format!(
                "{} {} {}",
                sanitize_display(&h.state),
                sanitize_display(h.branch.as_deref().unwrap_or("")),
                sanitize_display(h.oid_prefix.as_deref().unwrap_or(""))
            ),
            None => sanitize_display(git.reason.as_deref().unwrap_or("")).into_owned(),
        };
        lines.push(Line::from(vec![
            Span::styled("Git Bridge:", Style::default().fg(Color::Cyan)),
            Span::raw(format!(
                " {} ({})",
                sanitize_display(&git.status),
                head_desc.trim()
            )),
        ]));
    }

    if !app.status.warnings.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Warnings:",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )));
        for w in &app.status.warnings {
            lines.push(Line::from(format!("  - {}", sanitize_display(w))));
        }
    }

    let detail = Paragraph::new(lines)
        .block(pane_block(
            " Repository Summary ",
            app.focused_pane == PaneFocus::Right,
        ))
        .wrap(Wrap { trim: false })
        .scroll((app.status_scroll, 0));
    frame.render_widget(detail, panes[1]);
}

pub(crate) fn render_log(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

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
                let graph = app
                    .log_graph_prefixes
                    .get(i)
                    .map(String::as_str)
                    .unwrap_or("o ");
                let mut spans = vec![
                    Span::styled(graph, Style::default().fg(Color::Magenta)),
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&rev.change_id, 8))),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&rev.revision, 8))),
                        Style::default().fg(Color::Blue),
                    ),
                ];
                for b in &rev.branches {
                    spans.push(Span::styled(
                        format!("[{}] ", sanitize_display(b)),
                        Style::default().fg(Color::Green),
                    ));
                }
                if rev.has_conflict {
                    spans.push(Span::styled(
                        "[CONFLICT] ",
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ));
                }
                let desc = if rev.description.is_empty() {
                    "(no description)"
                } else {
                    rev.description.lines().next().unwrap_or("")
                };
                spans.push(Span::raw(sanitize_display(desc)));
                ListItem::new(Line::from(spans))
            })
            .collect()
    };

    let mut list_state = ListState::default();
    if !filtered.is_empty() {
        list_state.select(Some(app.log_selected));
    }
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
    let list = List::new(items)
        .block(pane_block(list_title, app.focused_pane == PaneFocus::Left))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, panes[0], &mut list_state);

    let mut detail_lines = Vec::new();
    if let Some(rev) = app.selected_log_revision() {
        detail_lines.push(Line::from(vec![
            Span::styled("Change ID: ", Style::default().fg(Color::Cyan)),
            Span::raw(sanitize_display(&rev.change_id)),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled("Revision:  ", Style::default().fg(Color::Cyan)),
            Span::raw(sanitize_display(&rev.revision)),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled("Signer:    ", Style::default().fg(Color::Cyan)),
            Span::raw(sanitize_display(&rev.signer)),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled("Timestamp: ", Style::default().fg(Color::Cyan)),
            Span::raw(sanitize_display(&rev.timestamp)),
        ]));
        if let Some(run) = &rev.agent_run {
            detail_lines.push(Line::from(vec![
                Span::styled("Agent Run: ", Style::default().fg(Color::Yellow)),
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

    let detail = Paragraph::new(detail_lines)
        .block(pane_block(
            " Revision Details ",
            app.focused_pane == PaneFocus::Right,
        ))
        .wrap(Wrap { trim: false })
        .scroll((app.log_scroll, 0));
    frame.render_widget(detail, panes[1]);
}

pub(crate) fn render_diff(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
        .split(area);

    let filtered = app.filtered_diff_indices();
    let filter = app.filter_for(Tab::Diff);
    let items: Vec<ListItem<'_>> = if app.diff.files.is_empty() {
        let msg = if app.tab_states[Tab::Diff.index()] == TabLoadState::Loading {
            "Loading diff..."
        } else {
            "No diff entries"
        };
        vec![ListItem::new(msg)]
    } else if filtered.is_empty() {
        vec![ListItem::new("No matching diff files")]
    } else {
        filtered
            .iter()
            .map(|&idx| {
                let f = &app.diff.files[idx];
                let stats = if f.binary {
                    "Bin".to_owned()
                } else {
                    format!(
                        "+{}/-{}",
                        f.insertions.unwrap_or(0),
                        f.deletions.unwrap_or(0)
                    )
                };
                ListItem::new(format!(
                    "[{}] {} ({stats})",
                    sanitize_display(&f.change),
                    sanitize_display(&f.path)
                ))
            })
            .collect()
    };

    let mut list_state = ListState::default();
    if !filtered.is_empty() {
        list_state.select(Some(app.diff_selected));
    }
    let base_title = format!(
        "Diff Files: {} (+{}/-{})",
        sanitize_display(&app.diff_target_label),
        app.diff.summary.insertions,
        app.diff.summary.deletions
    );
    let list_title = format_list_title(&base_title, filter, filtered.len(), app.diff.files.len());
    let list = List::new(items)
        .block(pane_block(list_title, app.focused_pane == PaneFocus::Left))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, panes[0], &mut list_state);

    let patch_lines: Vec<Line<'_>> = match app.selected_diff_file() {
        Some(file) => match &file.patch {
            Some(patch) => patch
                .lines()
                .map(|line| {
                    let style = if line.starts_with("@@") {
                        Style::default().fg(Color::Cyan)
                    } else if line.starts_with('+') && !line.starts_with("+++") {
                        Style::default().fg(Color::Green)
                    } else if line.starts_with('-') && !line.starts_with("---") {
                        Style::default().fg(Color::Red)
                    } else {
                        Style::default()
                    };
                    Line::from(Span::styled(sanitize_code_line(line), style))
                })
                .collect(),
            None => vec![Line::from(if file.binary {
                "Binary file changed"
            } else {
                "(no textual patch)"
            })],
        },
        None => vec![Line::from("No diff selected.")],
    };

    let patch = Paragraph::new(patch_lines)
        .block(pane_block(
            " Unified Patch (Tab: focus, PgUp/PgDn: scroll) ",
            app.focused_pane == PaneFocus::Right,
        ))
        .scroll((app.diff_scroll, 0));
    frame.render_widget(patch, panes[1]);
}

pub(crate) fn render_blame(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(28), Constraint::Percentage(72)])
        .split(area);

    let filtered = app.filtered_blame_file_indices();
    let filter = app.filter_for(Tab::Blame);
    let items: Vec<ListItem<'_>> = if app.files.files.is_empty() {
        let msg = if app.tab_states[Tab::Blame.index()] == TabLoadState::Loading {
            "Loading tracked files..."
        } else {
            "No tracked files"
        };
        vec![ListItem::new(msg)]
    } else if filtered.is_empty() {
        vec![ListItem::new("No matching files")]
    } else {
        filtered
            .iter()
            .map(|&idx| ListItem::new(sanitize_display(&app.files.files[idx])))
            .collect()
    };

    let mut list_state = ListState::default();
    if !filtered.is_empty() {
        list_state.select(Some(app.blame_file_selected));
    }
    let list_title = format_list_title(
        "Tracked Files",
        filter,
        filtered.len(),
        app.files.files.len(),
    );
    let list = List::new(items)
        .block(pane_block(list_title, app.focused_pane == PaneFocus::Left))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, panes[0], &mut list_state);

    let blame_lines: Vec<Line<'_>> = if app.blame.lines.is_empty() {
        let msg = if app.is_blame_loading() {
            "Loading blame..."
        } else {
            "Select a file to inspect blame."
        };
        vec![Line::from(msg)]
    } else {
        app.blame
            .lines
            .iter()
            .map(|l| {
                Line::from(vec![
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&l.change_id, 8))),
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::styled(
                        format!("{:<16} ", sanitize_display(short_id(&l.signer, 16))),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::styled(
                        format!("{:>4}: ", l.line_number),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::raw(sanitize_code_line(&l.content)),
                ])
            })
            .collect()
    };

    let blame_loading = if app.is_blame_loading() {
        " [Loading...]"
    } else {
        ""
    };
    let blame_title = format!(
        " Blame: {}{blame_loading} (Tab: focus, PgUp/PgDn: scroll) ",
        if app.blame.path.is_empty() {
            std::borrow::Cow::Borrowed("-")
        } else {
            sanitize_display(&app.blame.path)
        }
    );
    let blame_view = Paragraph::new(blame_lines)
        .block(pane_block(
            blame_title,
            app.focused_pane == PaneFocus::Right,
        ))
        .scroll((app.blame_scroll, 0));
    frame.render_widget(blame_view, panes[1]);
}

pub(crate) fn render_evolog(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let filtered = app.filtered_evolog_indices();
    let filter = app.filter_for(Tab::Evolog);
    let items: Vec<ListItem<'_>> = if app.evolog.entries.is_empty() {
        let msg = if app.tab_states[Tab::Evolog.index()] == TabLoadState::Loading {
            "Loading evolution log..."
        } else {
            "No evolution log entries."
        };
        vec![ListItem::new(msg)]
    } else if filtered.is_empty() {
        vec![ListItem::new("No matching evolution log entries.")]
    } else {
        filtered
            .iter()
            .map(|&idx| {
                let e = &app.evolog.entries[idx];
                let marker = if e.is_working_copy { "@" } else { "o" };
                let op = e.op_type.as_deref().unwrap_or("-");
                let desc = if e.description.is_empty() {
                    "(no description)"
                } else {
                    e.description.lines().next().unwrap_or("")
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{marker} "), Style::default().fg(Color::Magenta)),
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&e.change_id, 8))),
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&e.revision, 8))),
                        Style::default().fg(Color::Blue),
                    ),
                    Span::styled(
                        format!("[{}] ", sanitize_display(op)),
                        Style::default().fg(Color::Green),
                    ),
                    Span::styled(
                        format!("{} ", sanitize_display(&e.timestamp)),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::raw(format!(
                        "{} - {}",
                        sanitize_display(&e.signer),
                        sanitize_display(desc)
                    )),
                ]))
            })
            .collect()
    };

    let mut list_state = ListState::default();
    if !filtered.is_empty() {
        list_state.select(Some(app.evolog_selected));
    }
    let base_title = format!("Evolution Log ({})", sanitize_display(&app.evolog_target));
    let title = format_list_title(
        &base_title,
        filter,
        filtered.len(),
        app.evolog.entries.len(),
    );
    let list = List::new(items)
        .block(pane_block(title, true))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, area, &mut list_state);
}

pub(crate) fn render_conflicts(frame: &mut Frame<'_>, app: &App, area: Rect) {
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
                let mod_tag = if c.modified {
                    " [modified on disk]"
                } else {
                    ""
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", sanitize_display(&c.kind)),
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(sanitize_display(&c.path)),
                    Span::styled(
                        format!(
                            " (origin: {}, current: {}, base: {}, other: {}){mod_tag}",
                            sanitize_display(c.origin.as_deref().unwrap_or("-")),
                            sanitize_display(c.current.as_deref().unwrap_or("-")),
                            sanitize_display(c.base.as_deref().unwrap_or("-")),
                            sanitize_display(c.other.as_deref().unwrap_or("-"))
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
        "Active Conflicts (t: Take Side, m: Mark Resolved)",
        filter,
        filtered.len(),
        app.conflicts.conflicts.len(),
    );
    let list = List::new(items)
        .block(pane_block(title, true))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, area, &mut list_state);
}

pub(crate) fn render_agents(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(area);

    let filtered = app.filtered_agent_indices();
    let filter = app.filter_for(Tab::Agents);
    let items: Vec<ListItem<'_>> = if app.agents.runs.is_empty() {
        let msg = if app.tab_states[Tab::Agents.index()] == TabLoadState::Loading {
            "Loading agent runs..."
        } else {
            "No agent runs recorded in this repository."
        };
        vec![ListItem::new(msg)]
    } else if filtered.is_empty() {
        vec![ListItem::new("No matching agent runs.")]
    } else {
        filtered
            .iter()
            .map(|&idx| {
                let run = &app.agents.runs[idx];
                let undone = if run.undone { " [undone]" } else { "" };
                let workload = run.workload.as_deref().unwrap_or("agent");
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&run.run_id, 10))),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("[{}] ", sanitize_display(&run.status)),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::raw(format!(
                        "{} ({} ops){undone}",
                        sanitize_display(workload),
                        run.operations
                    )),
                ]))
            })
            .collect()
    };

    let mut list_state = ListState::default();
    if !filtered.is_empty() {
        list_state.select(Some(app.agent_selected));
    }
    let list_title = format_list_title(
        "Agent Runs (u: Dry-Run Undo Preview)",
        filter,
        filtered.len(),
        app.agents.runs.len(),
    );
    let list = List::new(items)
        .block(pane_block(list_title, app.focused_pane == PaneFocus::Left))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, panes[0], &mut list_state);

    let mut detail_lines = Vec::new();
    if let Some(detail) = &app.agent_detail {
        detail_lines.push(Line::from(format!(
            "Run ID:     {}",
            sanitize_display(&detail.run_id)
        )));
        detail_lines.push(Line::from(format!(
            "Workload:   {}",
            sanitize_display(detail.workload.as_deref().unwrap_or("-"))
        )));
        detail_lines.push(Line::from(format!(
            "Status:     {}",
            sanitize_display(&detail.status)
        )));
        detail_lines.push(Line::from(format!(
            "Started:    {}",
            sanitize_display(&detail.started_at)
        )));
        detail_lines.push(Line::from(format!(
            "Ended:      {}",
            sanitize_display(detail.ended_at.as_deref().unwrap_or("-"))
        )));
        detail_lines.push(Line::from(format!("Undone:     {}", detail.undone)));
        detail_lines.push(Line::from(""));
        detail_lines.push(Line::from(Span::styled(
            "Changed Files:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        if detail.changes.is_empty() {
            detail_lines.push(Line::from("  (no file changes recorded)"));
        } else {
            for c in &detail.changes {
                detail_lines.push(Line::from(format!(
                    "  [{}] {} (+{}/-{})",
                    sanitize_display(&c.action),
                    sanitize_display(&c.path),
                    c.added_lines.unwrap_or(0),
                    c.removed_lines.unwrap_or(0)
                )));
            }
        }
    } else if app.is_agent_detail_loading() {
        detail_lines.push(Line::from("Loading agent run details..."));
    } else {
        detail_lines.push(Line::from("Select an agent run to inspect details."));
    }

    let detail_title = if app.is_agent_detail_loading() {
        " Agent Run Details [Loading...] "
    } else {
        " Agent Run Details "
    };
    let detail = Paragraph::new(detail_lines)
        .block(pane_block(
            detail_title,
            app.focused_pane == PaneFocus::Right,
        ))
        .wrap(Wrap { trim: false })
        .scroll((app.agent_scroll, 0));
    frame.render_widget(detail, panes[1]);
}

pub(crate) fn render_proof_and_waves(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let mut verify_lines = Vec::new();
    if let Some(v) = &app.verify {
        verify_lines.push(Line::from(Span::styled(
            "Offline Repository Verification: PASS",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )));
        verify_lines.push(Line::from(format!("Verified Operations: {}", v.operations)));
        verify_lines.push(Line::from(format!("Verified Objects:    {}", v.objects)));
        verify_lines.push(Line::from(""));
        verify_lines.push(Line::from(Span::styled(
            "Signers:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        for s in &v.signers {
            let trust = if s.trusted { "trusted" } else { "untrusted" };
            verify_lines.push(Line::from(format!(
                "  - [{}] {} ({trust}) {}",
                sanitize_display(&s.kind),
                sanitize_display(short_id(&s.key_id, 12)),
                sanitize_display(s.label.as_deref().unwrap_or(""))
            )));
        }
        if !v.warnings.is_empty() {
            verify_lines.push(Line::from(""));
            for w in &v.warnings {
                verify_lines.push(Line::from(Span::styled(
                    format!("Warning: {}", sanitize_display(w)),
                    Style::default().fg(Color::Yellow),
                )));
            }
        }
    } else if app.is_verify_loading()
        || app.tab_states[Tab::ProofAndWaves.index()] == TabLoadState::Loading
    {
        verify_lines.push(Line::from("Running offline verification..."));
    } else {
        verify_lines.push(Line::from("Verification status unavailable."));
    }

    if let Some(proof) = &app.proof_show {
        verify_lines.push(Line::from(""));
        verify_lines.push(Line::from(Span::styled(
            "Proof Bundle (diagnostic):",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        verify_lines.push(Line::from(format!(
            "  Schema: {}",
            sanitize_display(proof.schema.as_deref().unwrap_or("-"))
        )));
        if let Some(ids) = &proof.ids {
            verify_lines.push(Line::from(format!(
                "  Bundle ID: {}",
                sanitize_display(ids.bundle_id.as_deref().unwrap_or("-"))
            )));
            verify_lines.push(Line::from(format!(
                "  Change ID: {}",
                sanitize_display(ids.change_id.as_deref().unwrap_or("-"))
            )));
        }
    } else if app.is_proof_show_loading() {
        verify_lines.push(Line::from(""));
        verify_lines.push(Line::from("Inspecting proof bundle..."));
    }

    let proof_widget = Paragraph::new(verify_lines)
        .block(pane_block(
            " Proof & Offline Verification ",
            app.focused_pane == PaneFocus::Left,
        ))
        .wrap(Wrap { trim: false })
        .scroll((app.proof_scroll, 0));
    frame.render_widget(proof_widget, panes[0]);

    let mut wave_lines = Vec::new();
    if let Some(plan) = &app.rehearse {
        wave_lines.push(Line::from(format!(
            "Stage: {} | Complete: {} | Candidates: {} | Pairs: {}",
            sanitize_display(&plan.stage),
            plan.complete,
            plan.totals.candidates,
            plan.totals.pairs
        )));
        wave_lines.push(Line::from(format!(
            "Pairs: {} clean-disjoint, {} clean-overlap, {} conflict, {} error",
            plan.totals.clean_disjoint,
            plan.totals.clean_overlap,
            plan.totals.conflict,
            plan.totals.error
        )));
        if let Some(waves) = &plan.waves {
            wave_lines.push(Line::from(""));
            wave_lines.push(Line::from(Span::styled(
                format!(
                    "Repair Waves: {} real-conflict vs {} file-overlap",
                    waves.real_conflict_waves, waves.file_overlap_waves
                ),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )));
            for wave in &waves.waves {
                let status = if wave.verified {
                    "verified"
                } else {
                    "unverified"
                };
                wave_lines.push(Line::from(format!(
                    "  Wave {} ({} candidate(s), {status}):",
                    wave.wave,
                    wave.members.len()
                )));
                for m in &wave.members {
                    let name = plan
                        .candidates
                        .get(m.index)
                        .map_or_else(|| format!("#{}", m.index), |c| c.name.clone());
                    wave_lines.push(Line::from(format!(
                        "    - {}: {}",
                        sanitize_display(&name),
                        sanitize_display(&m.explanation)
                    )));
                }
            }
            if !waves.excluded.is_empty() {
                wave_lines.push(Line::from("  Excluded:"));
                for ex in &waves.excluded {
                    let name = plan
                        .candidates
                        .get(ex.index)
                        .map_or_else(|| format!("#{}", ex.index), |c| c.name.clone());
                    wave_lines.push(Line::from(format!(
                        "    - {} [{}]: {}",
                        sanitize_display(&name),
                        sanitize_display(&ex.state),
                        sanitize_display(ex.reason.as_deref().unwrap_or("-"))
                    )));
                }
            }
        }
    } else if let Some(err) = &app.rehearse_error {
        wave_lines.push(Line::from(Span::styled(
            "Rehearsal Waves unavailable:",
            Style::default().fg(Color::Yellow),
        )));
        wave_lines.push(Line::from(sanitize_display(err)));
    } else if app.is_rehearse_loading()
        || app.tab_states[Tab::ProofAndWaves.index()] == TabLoadState::Loading
    {
        wave_lines.push(Line::from("Loading M9a rehearsal waves..."));
    } else {
        wave_lines.push(Line::from("No M9a rehearsal waves loaded."));
    }

    let waves_widget = Paragraph::new(wave_lines)
        .block(pane_block(
            " M9a Rehearsal Waves ",
            app.focused_pane == PaneFocus::Right,
        ))
        .wrap(Wrap { trim: false })
        .scroll((app.waves_scroll, 0));
    frame.render_widget(waves_widget, panes[1]);
}
