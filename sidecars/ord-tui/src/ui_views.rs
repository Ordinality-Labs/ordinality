//! Per-tab pane renderers for `ord-tui`.
//!
//! Each split-pane renderer clamps its detail scroll offset against the active
//! viewport and draws a vertical scrollbar whenever pane content overflows.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::model::short_id;
use crate::sanitize::sanitize_display;
use crate::ui::{
    format_list_title, pane_block, record_split_panes, render_detail_paragraph, render_tab_list,
    split_horizontal,
};
use crate::ui_detail_lines::{
    build_agent_detail_lines, build_status_detail_lines, build_waves_detail_lines,
};
use crate::ui_diff::{code_view_mode_indicator, format_hunk_badge, render_code_pane};
use crate::ui_evolog_preview::{
    build_evolog_metadata_lines, build_evolog_preview_lines, format_evolog_preview_title,
    split_evolog_right_pane,
};
pub(crate) use crate::ui_log::render_log;
pub(crate) use crate::ui_oplog::render_oplog;
use crate::ui_status_preview::{
    build_status_compact_summary_lines, build_status_preview_lines, split_status_right_pane,
};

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

    if !app.status_has_preview() {
        let lines = build_status_detail_lines(app, theme);
        render_detail_paragraph(
            frame,
            app,
            PaneFocus::Right,
            panes[1],
            " Repository Summary ",
            lines,
            app.status_scroll,
            Some(app.pane_search(Tab::Status)),
        );
        return;
    }

    let summary_lines = build_status_compact_summary_lines(app, theme);
    let summary_inner_width = panes[1].width.saturating_sub(2).max(1);
    let summary_rows = crate::ui_modals::wrapped_lines_rows(&summary_lines, summary_inner_width);
    let Some([summary_area, preview_area]) = split_status_right_pane(panes[1], summary_rows) else {
        let lines = build_status_detail_lines(app, theme);
        render_detail_paragraph(
            frame,
            app,
            PaneFocus::Right,
            panes[1],
            " Repository Summary ",
            lines,
            app.status_scroll,
            Some(app.pane_search(Tab::Status)),
        );
        return;
    };

    let summary_widget = Paragraph::new(summary_lines)
        .block(pane_block(" Repository Summary ", false, theme))
        .wrap(Wrap { trim: false });
    frame.render_widget(summary_widget, summary_area);

    let preview_inner_width = preview_area.width.saturating_sub(2).max(1);
    let preview_lines = build_status_preview_lines(app, theme, preview_inner_width);
    let mode = code_view_mode_indicator(app.wrap_code, app.status_hscroll);
    let preview_title = match app.selected_status_change() {
        Some(change) => format!(" Diff Preview: {}{mode} ", sanitize_display(&change.path)),
        None => format!(" Diff Preview{mode} "),
    };
    render_code_pane(
        frame,
        app,
        PaneFocus::Right,
        preview_area,
        preview_title,
        preview_lines,
        (app.status_scroll, app.status_hscroll),
        app.wrap_code,
        Some(app.pane_search(Tab::Status)),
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

    let inner_width = panes[1].width.saturating_sub(2).max(1);
    let projected = crate::ui_diff::project_selected_diff_patch(app, theme, inner_width);

    let layout_label = match projected.effective_layout {
        crate::ui_diff_split::EffectiveDiffLayout::Unified => "Unified Patch",
        crate::ui_diff_split::EffectiveDiffLayout::SideBySide => "Side-by-Side Diff",
        crate::ui_diff_split::EffectiveDiffLayout::UnifiedNarrowFallback => {
            "Unified Patch [Narrow]"
        }
    };
    let toggle_key = app.keymap.label(crate::keymap::Action::ToggleDiffLayout);
    let mode = code_view_mode_indicator(app.wrap_code, app.diff_hscroll);
    let patch_title = if app.diff_target.is_read_only() {
        let back_hint = if app.diff_return_tab.is_some() {
            " Esc:back"
        } else {
            ""
        };
        format!(" {layout_label} [Read-Only]{mode} ({toggle_key}:view {{/}}:hunk{back_hint}) ")
    } else {
        format!(" {layout_label}{mode}{sel_tag} ({toggle_key}:view {{/}}:hunk Spc:sel x/L/S) ")
    };
    render_code_pane(
        frame,
        app,
        PaneFocus::Right,
        panes[1],
        patch_title,
        crate::ui_diff::borrow_lines(&projected.lines),
        (app.diff_scroll, projected.paragraph_hscroll),
        projected.paragraph_wrap,
        Some(app.pane_search(Tab::Diff)),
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
    let blame_search = app.pane_search(Tab::Blame);
    let blame_hints = if blame_search.editing || blame_search.is_active() {
        ""
    } else {
        " (Enter: diff, e: evolog, C: copy, h/l: pan, W: wrap)"
    };
    let blame_title = format!(
        " Blame: {}{blame_loading}{blame_mode}{blame_hints} ",
        if app.blame.path.is_empty() {
            std::borrow::Cow::Borrowed("-")
        } else {
            sanitize_display(&app.blame.path)
        }
    );
    render_code_pane(
        frame,
        app,
        PaneFocus::Right,
        panes[1],
        blame_title,
        blame_lines,
        (app.blame_scroll, app.blame_hscroll),
        app.wrap_code,
        Some(app.pane_search(Tab::Blame)),
    );
}

pub(crate) fn render_evolog(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = split_horizontal(app, area, 45, 55);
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
        panes[0],
        items,
        (!filtered.is_empty()).then_some(app.evolog_selected),
        pane_block(title, app.focused_pane == PaneFocus::Left, theme),
    );

    let metadata_lines = build_evolog_metadata_lines(app, theme);
    if app.selected_evolog_entry().is_none() {
        render_detail_paragraph(
            frame,
            app,
            PaneFocus::Right,
            panes[1],
            " Entry Metadata ",
            metadata_lines,
            app.evolog_scroll,
            Some(app.pane_search(Tab::Evolog)),
        );
        return;
    }

    let meta_inner_width = panes[1].width.saturating_sub(2).max(1);
    let meta_rows = crate::ui_modals::wrapped_lines_rows(&metadata_lines, meta_inner_width);
    let Some([meta_area, preview_area]) = split_evolog_right_pane(panes[1], meta_rows) else {
        render_detail_paragraph(
            frame,
            app,
            PaneFocus::Right,
            panes[1],
            " Entry Metadata ",
            metadata_lines,
            app.evolog_scroll,
            Some(app.pane_search(Tab::Evolog)),
        );
        return;
    };

    let meta_widget = Paragraph::new(metadata_lines)
        .block(pane_block(" Entry Metadata ", false, theme))
        .wrap(Wrap { trim: false });
    frame.render_widget(meta_widget, meta_area);

    let preview_inner_width = preview_area.width.saturating_sub(2).max(1);
    let preview_lines = build_evolog_preview_lines(app, theme, preview_inner_width);
    let mode = code_view_mode_indicator(app.wrap_code, app.evolog_hscroll);
    let preview_title = format_evolog_preview_title(app, &mode);
    render_code_pane(
        frame,
        app,
        PaneFocus::Right,
        preview_area,
        preview_title,
        preview_lines,
        (app.evolog_scroll, app.evolog_hscroll),
        app.wrap_code,
        Some(app.pane_search(Tab::Evolog)),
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
        "Agent Runs (d:Diff c:Ckpt R:Rollback m:Compare P:Promote x:Close u:Undo)",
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
        app,
        PaneFocus::Right,
        panes[1],
        detail_title,
        detail_lines,
        app.agent_scroll,
        Some(app.pane_search(Tab::Agents)),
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
        app,
        PaneFocus::Left,
        panes[0],
        " Proof & Offline Verification ",
        verify_lines,
        app.proof_scroll,
        None,
    );

    let wave_lines = build_waves_detail_lines(app, theme);
    render_detail_paragraph(
        frame,
        app,
        PaneFocus::Right,
        panes[1],
        " M9a Rehearsal Waves ",
        wave_lines,
        app.waves_scroll,
        Some(app.pane_search(Tab::ProofAndWaves)),
    );
}
