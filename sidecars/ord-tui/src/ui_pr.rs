//! Ratatui renderer for `Tab::PullRequests` (current-branch PR, open PRs,
//! stack sync status, CI checks, review comments, and offline readiness).

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab};
use crate::sanitize::sanitize_display;
use crate::ui::{
    format_list_title, pane_block, record_split_panes, render_detail_paragraph, render_tab_list,
};

pub(crate) fn render_pull_requests(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(44), Constraint::Percentage(56)])
        .split(area);
    record_split_panes(app, panes[0], Some(panes[1]));

    render_pr_list_pane(frame, app, panes[0]);
    render_pr_detail_pane(frame, app, panes[1]);
}

fn render_pr_list_pane(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let prs = app.visible_prs();
    let filtered = app.filtered_pr_indices();
    let current_num = app
        .pr_status
        .as_ref()
        .and_then(|s| s.current_branch.as_ref())
        .map(|p| p.number);

    let title = format_list_title(
        "Pull Requests & Stack",
        app.filter_for(Tab::PullRequests),
        filtered.len(),
        prs.len(),
    );
    let block = pane_block(title, app.focused_pane == PaneFocus::Left, theme);

    if !app.pr_loaded_from_forge && prs.is_empty() {
        let lines = vec![
            Line::from(Span::styled(
                "Offline by default (no forge network calls yet).",
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from("  r : Fetch PR status, stack, and open PRs from forge"),
            Line::from("  K : Run offline `ord pr check` readiness"),
            Line::from("  F : `ord git fetch --prune`"),
            Line::from("  p : Preview & run `ord pull` / `ord pull --stack`"),
            Line::from("  P : Preview & run `ord git push`"),
            Line::from("  Y : `ord git sync`"),
        ];
        let widget = Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false });
        frame.render_widget(widget, area);
        return;
    }

    if filtered.is_empty() {
        let empty = Paragraph::new(Line::from(Span::styled(
            "No pull requests loaded or matching filter. Press `r` to refresh or `N` to create.",
            Style::default().fg(theme.muted),
        )))
        .block(block)
        .wrap(Wrap { trim: false });
        frame.render_widget(empty, area);
        return;
    }

    let items: Vec<ListItem<'_>> = filtered
        .iter()
        .filter_map(|&idx| prs.get(idx))
        .map(|pr| {
            let marker = if current_num == Some(pr.number) {
                "* "
            } else {
                "  "
            };
            let state_color = match pr.state.to_uppercase().as_str() {
                "OPEN" => theme.success,
                "MERGED" => theme.graph,
                "CLOSED" => theme.error,
                _ => theme.warning,
            };
            ListItem::new(Line::from(vec![
                Span::styled(marker, Style::default().fg(theme.accent)),
                Span::styled(
                    format!("#{} ", pr.number),
                    Style::default()
                        .fg(theme.warning)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("[{}] ", sanitize_display(&pr.state)),
                    Style::default().fg(state_color),
                ),
                Span::raw(sanitize_display(&pr.title)),
            ]))
        })
        .collect();

    let selected =
        (!items.is_empty()).then_some(app.pr_selected.min(items.len().saturating_sub(1)));
    render_tab_list(frame, app, Tab::PullRequests, area, items, selected, block);
}

fn render_pr_detail_pane(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let lines = build_pr_detail_lines(app, theme);
    render_detail_paragraph(
        frame,
        app,
        PaneFocus::Right,
        area,
        " PR Details / Stack / Checks / Comments ",
        lines,
        app.pr_scroll,
        Some(app.pane_search(Tab::PullRequests)),
    );
}

/// Builds all sanitized lines for the `Tab::PullRequests` right-hand detail pane.
pub(crate) fn build_pr_detail_lines<'a>(
    app: &'a App,
    theme: &crate::theme::Theme,
) -> Vec<Line<'a>> {
    let mut lines: Vec<Line<'a>> = Vec::new();

    if let Some(status) = &app.pr_status {
        lines.push(Line::from(vec![
            Span::styled(
                "Forge: ",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "{} ({})  Branch: {}",
                sanitize_display(&status.forge),
                sanitize_display(&status.repo),
                status
                    .branch
                    .as_deref()
                    .map(|b| sanitize_display(b).into_owned())
                    .unwrap_or_else(|| "(detached)".to_owned())
            )),
        ]));
    }

    if let Some(stack) = &app.pr_stack
        && !stack.entries.is_empty()
    {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Stack Status (trunk: {})", sanitize_display(&stack.trunk)),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        for entry in &stack.entries {
            let cur = if entry.is_current { "*" } else { " " };
            let pr_label = match &entry.pr {
                Some(p) => format!(
                    "#{} [{}]",
                    p.number,
                    if p.draft {
                        "DRAFT".to_owned()
                    } else {
                        sanitize_display(&p.state).into_owned()
                    }
                ),
                None => "(no PR)".to_owned(),
            };
            let ready = if entry.ready { "READY" } else { "pending" };
            lines.push(Line::from(format!(
                " {cur}{}. {} -> {} | {} | checks:{}/{}({}) | review:{} | {}",
                entry.position,
                sanitize_display(&entry.head_ref),
                sanitize_display(&entry.base_ref),
                pr_label,
                entry.checks.pass,
                entry.checks.total,
                sanitize_display(&entry.checks.summary),
                entry
                    .review_decision
                    .as_deref()
                    .map(|d| sanitize_display(d).into_owned())
                    .unwrap_or_else(|| "none".to_owned()),
                ready
            )));
        }
    }

    let selected_pr = app.selected_pr();
    let selected_num = selected_pr.as_ref().map(|p| p.number);

    if let Some(detail) = app
        .pr_detail
        .as_ref()
        .filter(|d| selected_num == Some(d.number))
    {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "PR #{}: {} [{}]",
                detail.number,
                sanitize_display(&detail.title),
                if detail.draft {
                    "DRAFT".to_owned()
                } else {
                    sanitize_display(&detail.state).into_owned()
                }
            ),
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(format!(
            "Author: @{} | Refs: {} -> {}",
            sanitize_display(&detail.author),
            sanitize_display(&detail.head_ref),
            sanitize_display(&detail.base_ref),
        )));
        if !detail.url.is_empty() {
            lines.push(Line::from(format!(
                "URL: {}",
                sanitize_display(&detail.url)
            )));
        }
        if !detail.body.trim().is_empty() {
            lines.push(Line::from(""));
            for body_line in detail.body.lines().take(12) {
                lines.push(Line::from(sanitize_display(body_line).into_owned()));
            }
        }
    } else if let Some(pr) = selected_pr {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Selected PR #{}: {}",
                pr.number,
                sanitize_display(&pr.title)
            ),
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(format!(
            "Refs: {} -> {} | Author: @{}",
            sanitize_display(&pr.head_ref),
            sanitize_display(&pr.base_ref),
            sanitize_display(&pr.author)
        )));
        lines.push(Line::from(Span::styled(
            "Press Enter to load CI checks & review comments.",
            Style::default().fg(theme.muted),
        )));
    }

    if let Some(checks) = app
        .pr_checks
        .as_ref()
        .filter(|c| selected_num == Some(c.number))
    {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "CI Checks (#{}, {} total):",
                checks.number,
                checks.checks.len()
            ),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        if checks.checks.is_empty() {
            lines.push(Line::from("  (none)"));
        } else {
            for c in &checks.checks {
                let color = match c.bucket.as_str() {
                    "pass" => theme.success,
                    "fail" | "cancel" => theme.error,
                    _ => theme.warning,
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("  [{}] ", sanitize_display(&c.bucket)),
                        Style::default().fg(color),
                    ),
                    Span::raw(format!(
                        "{} ({})",
                        sanitize_display(&c.name),
                        sanitize_display(&c.state)
                    )),
                ]));
            }
        }
    }

    if let Some(comments) = app
        .pr_comments
        .as_ref()
        .filter(|c| selected_num == Some(c.number))
    {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Review Comments (#{}, decision: {}):",
                comments.number,
                comments
                    .review_decision
                    .as_deref()
                    .map(|d| sanitize_display(d).into_owned())
                    .unwrap_or_else(|| "none".to_owned())
            ),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        for rev in &comments.reviews {
            lines.push(Line::from(format!(
                "  [{}] @{}: {}",
                sanitize_display(&rev.state),
                sanitize_display(&rev.author),
                sanitize_display(rev.body.trim())
            )));
        }
        for comment in &comments.comments {
            lines.push(Line::from(format!(
                "  @{}: {}",
                sanitize_display(&comment.author),
                sanitize_display(comment.body.trim())
            )));
        }
        for thread in &comments.threads {
            let loc = match thread.line {
                Some(line) => format!("{}:{line}", sanitize_display(&thread.path)),
                None => sanitize_display(&thread.path).into_owned(),
            };
            let state = if thread.resolved {
                "resolved"
            } else {
                "unresolved"
            };
            lines.push(Line::from(format!("  {loc} [{state}]")));
            for c in &thread.comments {
                lines.push(Line::from(format!(
                    "    @{}: {}",
                    sanitize_display(&c.author),
                    sanitize_display(c.body.trim())
                )));
            }
        }
    }

    if let Some(report) = &app.pr_check_report {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Offline Readiness (`ord pr check`): {}",
                sanitize_display(&report.status)
            ),
            Style::default()
                .fg(if report.ready {
                    theme.success
                } else {
                    theme.warning
                })
                .add_modifier(Modifier::BOLD),
        )));
        for reason in &report.reasons {
            lines.push(Line::from(format!("  - {}", sanitize_display(reason))));
        }
        for b in &report.branches {
            lines.push(Line::from(format!(
                "  {} -> {}: {}",
                sanitize_display(&b.head_ref),
                sanitize_display(&b.base_ref),
                sanitize_display(&b.status)
            )));
        }
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "Actions: r=Fetch | Enter=Inspect | K=pr check | y=pr sync | o=checkout | N=create | M=ready/draft",
            Style::default().fg(theme.muted),
        )));
    }
    lines
}
