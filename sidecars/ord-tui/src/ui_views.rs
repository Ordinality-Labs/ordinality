//! Per-tab pane renderers for `ord-tui`.
//!
//! Each split-pane renderer clamps its detail scroll offset against the active
//! viewport and draws a vertical scrollbar whenever pane content overflows.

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
    split_horizontal,
};
use crate::ui_detail_lines::{
    build_agent_detail_lines, build_log_detail_lines, build_status_detail_lines,
    build_waves_detail_lines,
};
use crate::ui_diff::{code_view_mode_indicator, format_hunk_badge, render_code_pane};
pub(crate) use crate::ui_oplog::render_oplog;

pub(crate) fn render_status(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = split_horizontal(app, area, 45, 55);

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
            Style::default().fg(theme.muted),
        ))]
    } else if filtered.is_empty() {
        vec![ListItem::new(Span::styled(
            "No matching changes",
            Style::default().fg(theme.muted),
        ))]
    } else {
        filtered
            .iter()
            .map(|&idx| {
                let c = &app.status.changes[idx];
                let (code, color) = match c.kind.as_str() {
                    "added" => ("A", theme.diff_added),
                    "deleted" => ("D", theme.diff_deleted),
                    "modified" => ("M", theme.warning),
                    _ => ("?", theme.graph),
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

    let list_title = format_list_title(
        "Working Copy (Enter: Diff, b: Blame, s: Save, x: Restore)",
        filter,
        filtered.len(),
        app.status.changes.len(),
    );
    render_tab_list(
        frame,
        app,
        Tab::Status,
        panes[0],
        items,
        (!filtered.is_empty()).then_some(app.status_selected),
        pane_block(list_title, app.focused_pane == PaneFocus::Left, theme),
    );

    let lines = build_status_detail_lines(app, theme);
    render_detail_paragraph(
        frame,
        panes[1],
        " Repository Summary ",
        lines,
        app.status_scroll,
        app.focused_pane == PaneFocus::Right,
        Some(app.pane_search(Tab::Status)),
        theme,
    );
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
                let graph = app
                    .log_graph_prefixes
                    .get(i)
                    .map(String::as_str)
                    .unwrap_or("o ");
                let mut spans = vec![
                    Span::styled(graph, Style::default().fg(theme.graph)),
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&rev.change_id, 8))),
                        Style::default()
                            .fg(theme.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&rev.revision, 8))),
                        Style::default().fg(theme.revision_id),
                    ),
                ];
                for b in &rev.branches {
                    spans.push(Span::styled(
                        format!("[{}] ", sanitize_display(b)),
                        Style::default().fg(theme.success),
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

    let detail_lines = build_log_detail_lines(app, theme);
    render_detail_paragraph(
        frame,
        panes[1],
        " Revision Details ",
        detail_lines,
        app.log_scroll,
        app.focused_pane == PaneFocus::Right,
        Some(app.pane_search(Tab::Log)),
        theme,
    );
}

pub(crate) fn render_diff(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
        .split(area);
    record_split_panes(app, panes[0], Some(panes[1]));

    let filtered = app.filtered_diff_indices();
    let filter = app.filter_for(Tab::Diff);
    let items = crate::ui_diff::build_diff_list_items(app, &filtered);

    let sel_tag = format_hunk_badge(app.selected_hunk_count(), "hunk(s)");
    let base_title = format!(
        "Diff Files: {} (+{}/-{}){sel_tag}",
        sanitize_display(&app.diff_target_label),
        app.diff.summary.insertions,
        app.diff.summary.deletions
    );
    let list_title = format_list_title(&base_title, filter, filtered.len(), app.diff.files.len());
    render_tab_list(
        frame,
        app,
        Tab::Diff,
        panes[0],
        items,
        (!filtered.is_empty()).then_some(app.diff_selected),
        pane_block(list_title, app.focused_pane == PaneFocus::Left, theme),
    );

    let patch_lines = crate::ui_diff::build_selected_diff_patch_lines(app, theme);

    let mode = code_view_mode_indicator(app.wrap_code, app.diff_hscroll);
    let patch_title =
        format!(" Unified Patch{mode}{sel_tag} ({{/}}: hunk, Space: toggle, x/L/S: act) ");
    render_code_pane(
        frame,
        panes[1],
        patch_title,
        patch_lines,
        (app.diff_scroll, app.diff_hscroll),
        app.wrap_code,
        app.focused_pane == PaneFocus::Right,
        Some(app.pane_search(Tab::Diff)),
        theme,
    );
}

pub(crate) fn render_blame(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(28), Constraint::Percentage(72)])
        .split(area);
    record_split_panes(app, panes[0], Some(panes[1]));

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

    let list_title = format_list_title(
        "Tracked Files",
        filter,
        filtered.len(),
        app.files.files.len(),
    );
    render_tab_list(
        frame,
        app,
        Tab::Blame,
        panes[0],
        items,
        (!filtered.is_empty()).then_some(app.blame_file_selected),
        pane_block(list_title, app.focused_pane == PaneFocus::Left, theme),
    );

    let blame_lines = crate::ui_blame::build_blame_lines(app, theme);

    let blame_loading = if app.is_blame_loading() {
        " [Loading...]"
    } else {
        ""
    };
    let blame_mode = code_view_mode_indicator(app.wrap_code, app.blame_hscroll);
    let blame_title = format!(
        " Blame: {}{blame_loading}{blame_mode} (h/l: pan, W: wrap) ",
        if app.blame.path.is_empty() {
            std::borrow::Cow::Borrowed("-")
        } else {
            sanitize_display(&app.blame.path)
        }
    );
    render_code_pane(
        frame,
        panes[1],
        blame_title,
        blame_lines,
        (app.blame_scroll, app.blame_hscroll),
        app.wrap_code,
        app.focused_pane == PaneFocus::Right,
        Some(app.pane_search(Tab::Blame)),
        theme,
    );
}

pub(crate) fn render_evolog(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    record_split_panes(app, area, None);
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
                    Span::styled(format!("{marker} "), Style::default().fg(theme.graph)),
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&e.change_id, 8))),
                        Style::default().fg(theme.accent),
                    ),
                    Span::styled(
                        format!("{} ", sanitize_display(short_id(&e.revision, 8))),
                        Style::default().fg(theme.revision_id),
                    ),
                    Span::styled(
                        format!("[{}] ", sanitize_display(op)),
                        Style::default().fg(theme.success),
                    ),
                    Span::styled(
                        format!("{} ", sanitize_display(&e.timestamp)),
                        Style::default().fg(theme.muted),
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

    let base_title = format!("Evolution Log ({})", sanitize_display(&app.evolog_target));
    let title = format_list_title(
        &base_title,
        filter,
        filtered.len(),
        app.evolog.entries.len(),
    );
    render_tab_list(
        frame,
        app,
        Tab::Evolog,
        area,
        items,
        (!filtered.is_empty()).then_some(app.evolog_selected),
        pane_block(title, true, theme),
    );
}

pub(crate) fn render_agents(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(area);
    record_split_panes(app, panes[0], Some(panes[1]));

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
                            .fg(theme.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("[{}] ", sanitize_display(&run.status)),
                        Style::default().fg(theme.warning),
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

    let list_title = format_list_title(
        "Agent Runs (u: Dry-Run Undo Preview)",
        filter,
        filtered.len(),
        app.agents.runs.len(),
    );
    render_tab_list(
        frame,
        app,
        Tab::Agents,
        panes[0],
        items,
        (!filtered.is_empty()).then_some(app.agent_selected),
        pane_block(list_title, app.focused_pane == PaneFocus::Left, theme),
    );

    let detail_lines = build_agent_detail_lines(app, theme);

    let detail_title = if app.is_agent_detail_loading() {
        " Agent Run Details [Loading...] "
    } else {
        " Agent Run Details "
    };
    render_detail_paragraph(
        frame,
        panes[1],
        detail_title,
        detail_lines,
        app.agent_scroll,
        app.focused_pane == PaneFocus::Right,
        Some(app.pane_search(Tab::Agents)),
        theme,
    );
}

pub(crate) fn render_proof_and_waves(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);
    record_split_panes(app, panes[0], Some(panes[1]));

    let mut verify_lines = Vec::new();
    if let Some(v) = &app.verify {
        verify_lines.push(Line::from(Span::styled(
            "Offline Repository Verification: PASS",
            Style::default()
                .fg(theme.success)
                .add_modifier(Modifier::BOLD),
        )));
        verify_lines.push(Line::from(format!("Verified Operations: {}", v.operations)));
        verify_lines.push(Line::from(format!("Verified Objects:    {}", v.objects)));
        verify_lines.push(Line::from(""));
        verify_lines.push(Line::from(Span::styled(
            "Signers:",
            Style::default()
                .fg(theme.accent)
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
                    Style::default().fg(theme.warning),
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
                .fg(theme.accent)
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

    render_detail_paragraph(
        frame,
        panes[0],
        " Proof & Offline Verification ",
        verify_lines,
        app.proof_scroll,
        app.focused_pane == PaneFocus::Left,
        None,
        theme,
    );

    let wave_lines = build_waves_detail_lines(app, theme);
    render_detail_paragraph(
        frame,
        panes[1],
        " M9a Rehearsal Waves ",
        wave_lines,
        app.waves_scroll,
        app.focused_pane == PaneFocus::Right,
        Some(app.pane_search(Tab::ProofAndWaves)),
        theme,
    );
}
