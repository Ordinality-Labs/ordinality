//! Shared right-pane detail line builders for `Tab::Status`, `Tab::Log`,
//! `Tab::Agents`, and `Tab::ProofAndWaves`.

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::app::{App, Tab, TabLoadState};
use crate::app_log_preview::LogStatPreview;
use crate::model::{short_id, DiffFile};
use crate::sanitize::sanitize_display;
use crate::theme::Theme;

pub(crate) fn build_status_detail_lines<'a>(app: &'a App, theme: &Theme) -> Vec<Line<'a>> {
    let mut lines = vec![
        Line::from(vec![
            Span::styled("Change ID: ", Style::default().fg(theme.accent)),
            Span::raw(if app.status.working_copy.is_empty() {
                std::borrow::Cow::Borrowed("-")
            } else {
                sanitize_display(&app.status.working_copy)
            }),
        ]),
        Line::from(vec![
            Span::styled("Parent:    ", Style::default().fg(theme.accent)),
            Span::raw(sanitize_display(
                app.status.parent.as_deref().unwrap_or("(root)"),
            )),
        ]),
        Line::from(vec![
            Span::styled("Conflicts: ", Style::default().fg(theme.accent)),
            Span::styled(
                app.status.conflicts.len().to_string(),
                if app.status.conflicts.is_empty() {
                    Style::default().fg(theme.success)
                } else {
                    Style::default()
                        .fg(theme.error)
                        .add_modifier(Modifier::BOLD)
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("Rescues:   ", Style::default().fg(theme.accent)),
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
            Span::styled("Git Bridge:", Style::default().fg(theme.accent)),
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
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        )));
        for w in &app.status.warnings {
            lines.push(Line::from(format!("  - {}", sanitize_display(w))));
        }
    }
    lines
}

pub(crate) fn build_log_detail_lines<'a>(app: &'a App, theme: &Theme) -> Vec<Line<'a>> {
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
        append_log_stat_lines(&mut detail_lines, app, &rev.revision, theme);
    } else {
        detail_lines.push(Line::from("No revisions found."));
    }
    detail_lines
}

fn change_badge_and_color(change: &str, theme: &Theme) -> (String, ratatui::style::Color) {
    match change {
        "added" | "A" => ("A".to_owned(), theme.success),
        "deleted" | "removed" | "D" => ("D".to_owned(), theme.error),
        "modified" | "M" => ("M".to_owned(), theme.warning),
        "renamed" | "R" => ("R".to_owned(), theme.accent),
        other => (sanitize_display(other).into_owned(), theme.muted),
    }
}

fn build_log_stat_file_line<'a>(file: &DiffFile, theme: &Theme) -> Line<'a> {
    let (badge, badge_color) = change_badge_and_color(&file.change, theme);
    let mut spans = vec![
        Span::raw("  "),
        Span::styled(
            format!("[{badge}] "),
            Style::default()
                .fg(badge_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(sanitize_display(&file.path).into_owned()),
    ];
    if let Some(old_path) = file.old_path.as_deref().filter(|p| !p.is_empty()) {
        spans.push(Span::styled(
            format!(" (from {})", sanitize_display(old_path)),
            Style::default().fg(theme.muted),
        ));
    }
    if file.binary {
        spans.push(Span::styled(" (binary)", Style::default().fg(theme.muted)));
    } else {
        spans.push(Span::styled(" (", Style::default().fg(theme.muted)));
        spans.push(Span::styled(
            format!("+{}", file.insertions.unwrap_or(0)),
            Style::default().fg(theme.success),
        ));
        spans.push(Span::styled("/", Style::default().fg(theme.muted)));
        spans.push(Span::styled(
            format!("-{}", file.deletions.unwrap_or(0)),
            Style::default().fg(theme.error),
        ));
        spans.push(Span::styled(")", Style::default().fg(theme.muted)));
    }
    Line::from(spans)
}

fn append_log_stat_lines<'a>(
    detail_lines: &mut Vec<Line<'a>>,
    app: &'a App,
    selected_revision: &str,
    theme: &Theme,
) {
    match &app.log_stat_preview {
        LogStatPreview::Loaded { revision, data } if revision == selected_revision => {
            detail_lines.push(Line::from(""));
            let file_count = data.summary.files;
            let file_word = if file_count == 1 { "file" } else { "files" };
            detail_lines.push(Line::from(vec![
                Span::styled(
                    "Changed Files ",
                    Style::default()
                        .fg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("({file_count} {file_word}, "),
                    Style::default().fg(theme.muted),
                ),
                Span::styled(
                    format!("+{}", data.summary.insertions),
                    Style::default().fg(theme.success),
                ),
                Span::styled("/", Style::default().fg(theme.muted)),
                Span::styled(
                    format!("-{}", data.summary.deletions),
                    Style::default().fg(theme.error),
                ),
                Span::styled("):", Style::default().fg(theme.muted)),
            ]));
            if data.files.is_empty() {
                detail_lines.push(Line::from(Span::styled(
                    "  (no file changes)",
                    Style::default().fg(theme.muted),
                )));
            } else {
                for file in &data.files {
                    detail_lines.push(build_log_stat_file_line(file, theme));
                }
            }
        }
        LogStatPreview::Loading { revision } if revision == selected_revision => {
            detail_lines.push(Line::from(""));
            detail_lines.push(Line::from(Span::styled(
                "Changed Files:",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )));
            detail_lines.push(Line::from(Span::styled(
                "  Loading changed files...",
                Style::default().fg(theme.muted),
            )));
        }
        LogStatPreview::Error { revision, message } if revision == selected_revision => {
            detail_lines.push(Line::from(""));
            detail_lines.push(Line::from(Span::styled(
                "Changed Files:",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )));
            detail_lines.push(Line::from(Span::styled(
                format!("  Error: {}", sanitize_display(message)),
                Style::default().fg(theme.error),
            )));
        }
        _ if app.is_log_stat_loading() => {
            detail_lines.push(Line::from(""));
            detail_lines.push(Line::from(Span::styled(
                "Changed Files:",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )));
            detail_lines.push(Line::from(Span::styled(
                "  Loading changed files...",
                Style::default().fg(theme.muted),
            )));
        }
        _ => {}
    }
}

pub(crate) fn build_agent_detail_lines<'a>(app: &'a App, theme: &Theme) -> Vec<Line<'a>> {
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
                .fg(theme.accent)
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
    detail_lines
}

pub(crate) fn build_waves_detail_lines<'a>(app: &'a App, theme: &Theme) -> Vec<Line<'a>> {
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
                    .fg(theme.accent)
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
            Style::default().fg(theme.warning),
        )));
        wave_lines.push(Line::from(sanitize_display(err)));
    } else if app.is_rehearse_loading()
        || app.tab_states[Tab::ProofAndWaves.index()] == TabLoadState::Loading
    {
        wave_lines.push(Line::from("Loading M9a rehearsal waves..."));
    } else {
        wave_lines.push(Line::from("No M9a rehearsal waves loaded."));
    }
    wave_lines
}
