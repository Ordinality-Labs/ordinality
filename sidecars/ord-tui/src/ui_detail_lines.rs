//! Shared right-pane detail line builders for `Tab::Status`, `Tab::Log`,
//! `Tab::Agents`, and `Tab::ProofAndWaves`.

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::app::{App, Tab, TabLoadState};
use crate::model::short_id;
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
    } else {
        detail_lines.push(Line::from("No revisions found."));
    }
    detail_lines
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
