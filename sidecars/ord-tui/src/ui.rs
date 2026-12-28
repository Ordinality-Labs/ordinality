//! Ratatui rendering for `ord-tui`.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use ratatui::Frame;

use crate::app::{App, Tab};
use crate::model::short_id;
use crate::sanitize::{sanitize_code_line, sanitize_display};

/// Renders the entire `ord-tui` screen for the current `App` state.
pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let footer_height = if app
        .banner
        .as_ref()
        .is_some_and(|b| b.is_error && b.hint.is_some())
    {
        4
    } else {
        3
    };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(footer_height),
        ])
        .split(frame.area());

    render_tabs(frame, app, chunks[0]);
    match app.active_tab {
        Tab::Status => render_status(frame, app, chunks[1]),
        Tab::Log => render_log(frame, app, chunks[1]),
        Tab::Diff => render_diff(frame, app, chunks[1]),
        Tab::Blame => render_blame(frame, app, chunks[1]),
        Tab::Evolog => render_evolog(frame, app, chunks[1]),
        Tab::Conflicts => render_conflicts(frame, app, chunks[1]),
        Tab::Agents => render_agents(frame, app, chunks[1]),
        Tab::ProofAndWaves => render_proof_and_waves(frame, app, chunks[1]),
    }
    render_footer(frame, app, chunks[2]);

    if app.show_help {
        render_help_modal(frame);
    } else if let Some(modal) = &app.undo_modal {
        render_undo_modal(frame, modal);
    }
}

fn render_tabs(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let use_compact = area.width < 92;
    let tight_padding = area.width < 77;
    let titles: Vec<Line<'_>> = Tab::ALL
        .iter()
        .map(|t| {
            Line::from(if use_compact {
                t.compact_title()
            } else {
                t.title()
            })
        })
        .collect();
    let repo_dir = app.client.repo_dir().display().to_string();
    let header = format!(
        " Ordinality TUI  [{}]  Change: {} ",
        sanitize_display(&repo_dir),
        if app.status.working_copy_prefix.is_empty() {
            std::borrow::Cow::Borrowed("-")
        } else {
            sanitize_display(&app.status.working_copy_prefix)
        }
    );
    let mut tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title(header))
        .select(app.active_tab.index())
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );
    if tight_padding {
        tabs = tabs.padding("", "");
    }
    frame.render_widget(tabs, area);
}

fn render_status(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);

    let items: Vec<ListItem<'_>> = if app.status.changes.is_empty() {
        vec![ListItem::new(Span::styled(
            "Working copy clean (no uncommitted file changes)",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        app.status
            .changes
            .iter()
            .map(|c| {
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
    if !app.status.changes.is_empty() {
        list_state.select(Some(app.status_selected));
    }
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Working Copy Changes (Enter: Diff, b: Blame) "),
        )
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
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Repository Summary "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(detail, panes[1]);
}

fn render_log(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    let items: Vec<ListItem<'_>> = app
        .log
        .revisions
        .iter()
        .enumerate()
        .map(|(i, rev)| {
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
        .collect();

    let mut list_state = ListState::default();
    if !app.log.revisions.is_empty() {
        list_state.select(Some(app.log_selected));
    }
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Revision Graph (Enter: Diff, e: Evolog) "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, panes[0], &mut list_state);

    let mut detail_lines = Vec::new();
    if let Some(rev) = app.log.revisions.get(app.log_selected) {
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
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Revision Details "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(detail, panes[1]);
}

fn render_diff(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
        .split(area);

    let items: Vec<ListItem<'_>> = if app.diff.files.is_empty() {
        vec![ListItem::new("No diff entries")]
    } else {
        app.diff
            .files
            .iter()
            .map(|f| {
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
    if !app.diff.files.is_empty() {
        list_state.select(Some(app.diff_selected));
    }
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(format!(
            " Diff Files: {} (+{}/-{}) ",
            sanitize_display(&app.diff_target_label),
            app.diff.summary.insertions,
            app.diff.summary.deletions
        )))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, panes[0], &mut list_state);

    let patch_lines: Vec<Line<'_>> = match app.diff.files.get(app.diff_selected) {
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
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Unified Patch (PgUp/PgDn to scroll) "),
        )
        .scroll((app.diff_scroll, 0));
    frame.render_widget(patch, panes[1]);
}

fn render_blame(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(28), Constraint::Percentage(72)])
        .split(area);

    let items: Vec<ListItem<'_>> = if app.files.files.is_empty() {
        vec![ListItem::new("No tracked files")]
    } else {
        app.files
            .files
            .iter()
            .map(|f| ListItem::new(sanitize_display(f)))
            .collect()
    };

    let mut list_state = ListState::default();
    if !app.files.files.is_empty() {
        list_state.select(Some(app.blame_file_selected));
    }
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Tracked Files "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, panes[0], &mut list_state);

    let blame_lines: Vec<Line<'_>> = if app.blame.lines.is_empty() {
        vec![Line::from("Select a file to inspect blame.")]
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

    let blame_view = Paragraph::new(blame_lines)
        .block(Block::default().borders(Borders::ALL).title(format!(
            " Blame: {} (PgUp/PgDn to scroll) ",
            if app.blame.path.is_empty() {
                std::borrow::Cow::Borrowed("-")
            } else {
                sanitize_display(&app.blame.path)
            }
        )))
        .scroll((app.blame_scroll, 0));
    frame.render_widget(blame_view, panes[1]);
}

fn render_evolog(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let items: Vec<ListItem<'_>> = if app.evolog.entries.is_empty() {
        vec![ListItem::new("No evolution log entries.")]
    } else {
        app.evolog
            .entries
            .iter()
            .map(|e| {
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
    if !app.evolog.entries.is_empty() {
        list_state.select(Some(app.evolog_selected));
    }
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(format!(
            " Evolution Log ({}) ",
            sanitize_display(&app.evolog_target)
        )))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, area, &mut list_state);
}

fn render_conflicts(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let items: Vec<ListItem<'_>> = if app.conflicts.conflicts.is_empty() {
        vec![ListItem::new(Span::styled(
            "No active conflicts in working copy.",
            Style::default().fg(Color::Green),
        ))]
    } else {
        app.conflicts
            .conflicts
            .iter()
            .map(|c| {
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
    if !app.conflicts.conflicts.is_empty() {
        list_state.select(Some(app.conflict_selected));
    }
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Active Conflicts (use `ord resolve` in terminal to resolve) "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, area, &mut list_state);
}

fn render_agents(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(area);

    let items: Vec<ListItem<'_>> = if app.agents.runs.is_empty() {
        vec![ListItem::new("No agent runs recorded in this repository.")]
    } else {
        app.agents
            .runs
            .iter()
            .map(|run| {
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
    if !app.agents.runs.is_empty() {
        list_state.select(Some(app.agent_selected));
    }
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Agent Runs (u: Dry-Run Undo Preview) "),
        )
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
    } else {
        detail_lines.push(Line::from("Select an agent run to inspect details."));
    }

    let detail = Paragraph::new(detail_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Agent Run Details "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(detail, panes[1]);
}

fn render_proof_and_waves(frame: &mut Frame<'_>, app: &App, area: Rect) {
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
    }

    let proof_widget = Paragraph::new(verify_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Proof & Offline Verification "),
        )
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
    } else {
        wave_lines.push(Line::from("No M9a rehearsal waves loaded."));
    }

    let waves_widget = Paragraph::new(wave_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" M9a Rehearsal Waves "),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.proof_scroll, 0));
    frame.render_widget(waves_widget, panes[1]);
}

fn render_footer(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let mut block = Block::default().borders(Borders::ALL);
    let lines: Vec<Line<'_>> = match &app.banner {
        Some(banner) if banner.is_error => {
            let extra_errors = app.total_error_count().saturating_sub(1);
            if extra_errors > 0 {
                block = block.title(format!(" +{extra_errors} more "));
            }
            let mut out = vec![Line::from(vec![
                Span::styled(
                    "ERROR: ",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                ),
                Span::raw(sanitize_display(&banner.message)),
            ])];
            if let Some(hint) = banner.hint.as_deref() {
                out.push(Line::from(vec![
                    Span::styled("Hint: ", Style::default().fg(Color::Yellow)),
                    Span::raw(sanitize_display(hint)),
                ]));
            }
            out
        }
        Some(banner) => vec![Line::from(vec![
            Span::styled("INFO: ", Style::default().fg(Color::Green)),
            Span::raw(sanitize_display(&banner.message)),
        ])],
        None => vec![Line::from(
            "1-8/Tab: Switch View | j/k: Move | Enter: Inspect | u: Preview Agent Undo | r: Refresh | ?: Help | q: Quit",
        )],
    };
    let footer = Paragraph::new(lines).block(block);
    frame.render_widget(footer, area);
}

fn render_undo_modal(frame: &mut Frame<'_>, modal: &crate::app::UndoPreviewModal) {
    let area = centered_rect(70, 60, frame.area());
    frame.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                "Dry-Run Preview: ord undo --run {}",
                sanitize_display(&modal.run_id)
            ),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    if modal.plan.noop || modal.plan.plans.is_empty() {
        lines.push(Line::from("Nothing to undo for this run."));
    } else {
        lines.push(Line::from("Planned file actions:"));
        for p in &modal.plan.plans {
            lines.push(Line::from(format!(
                "  - [{}] {}",
                sanitize_display(&p.action),
                sanitize_display(&p.path)
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Press [y] to execute `ord undo --run --yes --json`, or [n]/[Esc] to cancel.",
        Style::default().fg(Color::Cyan),
    )));

    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm Selective Agent Run Undo "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, area);
}

fn render_help_modal(frame: &mut Frame<'_>) {
    let area = centered_rect(65, 60, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("Ordinality TUI Keybindings (all data via `ord --json`)"),
        Line::from(""),
        Line::from("  1..8 / Tab / Shift+Tab : Switch pane"),
        Line::from("  j / k / Up / Down      : Move selection"),
        Line::from("  PgUp / PgDn            : Scroll diff / blame / waves"),
        Line::from("  Enter                  : Open diff for selected file or revision"),
        Line::from("  b (on Status)          : Open Blame for selected file"),
        Line::from("  e (on Log)             : Open Evolution Log for selected revision"),
        Line::from("  u (on Agents)          : Dry-run preview of `ord undo --run`"),
        Line::from("  r                      : Refresh active view"),
        Line::from("  ? / Esc / q / Ctrl+C   : Toggle help / Close modal / Quit"),
    ];
    let help = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Help "))
        .wrap(Wrap { trim: false });
    frame.render_widget(help, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}
