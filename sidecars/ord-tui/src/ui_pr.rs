//! Ratatui renderer for `Tab::PullRequests` (current-branch PR, open PRs,
//! stack sync status, CI checks, review comments, and offline readiness).

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab};
use crate::model_remote::PrDetailView;
use crate::pane_search::{append_search_title, highlight_lines_for_search};
use crate::sanitize::sanitize_display;
use crate::ui::{
    clamp_scroll_offset, format_list_title, pane_block, pane_max_scroll, record_split_panes,
    render_detail_paragraph, render_tab_list, render_vertical_scrollbar,
};
use crate::ui_diff::HunkRenderState;
use crate::ui_diff_split::{project_patch_lines, EffectiveDiffLayout};
use crate::ui_modals::wrapped_lines_rows;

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

fn pr_detail_pane_title(app: &App, diff_layout: Option<EffectiveDiffLayout>) -> String {
    let thread_count = app.selected_pr_threads().len();
    let overview = if app.pr_detail_view == PrDetailView::Overview {
        "[Overview]"
    } else {
        "Overview"
    };
    let diff_label = match (app.pr_detail_view == PrDetailView::Diff, diff_layout) {
        (true, Some(EffectiveDiffLayout::SideBySide)) => "[Diff: Split]".to_owned(),
        (true, Some(EffectiveDiffLayout::UnifiedNarrowFallback)) => {
            "[Diff: Unified (narrow)]".to_owned()
        }
        (true, _) => "[Diff]".to_owned(),
        (false, _) => "Diff".to_owned(),
    };
    let threads = if app.pr_detail_view == PrDetailView::Threads {
        format!("[Threads ({thread_count})]")
    } else if thread_count > 0 {
        format!("Threads ({thread_count})")
    } else {
        "Threads".to_owned()
    };
    format!(" PR: {overview} | {diff_label} | {threads} ")
}

fn render_pr_detail_pane(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    if app.pr_detail_view == PrDetailView::Diff {
        render_pr_diff_pane(frame, app, area);
        return;
    }
    let lines = build_pr_detail_lines(app, theme);
    let title = pr_detail_pane_title(app, None);
    render_detail_paragraph(
        frame,
        app,
        PaneFocus::Right,
        area,
        title,
        lines,
        app.pr_scroll,
        Some(app.pane_search(Tab::PullRequests)),
    );
}

fn render_pr_diff_pane(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let inner_width = area.width.saturating_sub(2).max(1);
    let (lines, effective_layout, paragraph_wrap, paragraph_hscroll) =
        build_pr_diff_projection(app, theme, inner_width);
    let search = Some(app.pane_search(Tab::PullRequests));
    let title = append_search_title(
        pr_detail_pane_title(app, Some(effective_layout)),
        search,
        theme,
    );
    let focused = app.focused_pane == PaneFocus::Right;
    let block = pane_block(title, focused, theme);
    let lines = highlight_lines_for_search(lines, search, theme);
    let total_rows = if paragraph_wrap {
        wrapped_lines_rows(&lines, inner_width)
    } else {
        lines.len()
    };
    app.set_cached_pane_max_scroll(PaneFocus::Right, pane_max_scroll(total_rows, area));
    let scroll = clamp_scroll_offset(app.pr_scroll, total_rows, area);
    let mut widget = Paragraph::new(lines)
        .block(block)
        .scroll((scroll, paragraph_hscroll));
    if paragraph_wrap {
        widget = widget.wrap(Wrap { trim: false });
    }
    frame.render_widget(widget, area);
    render_vertical_scrollbar(frame, area, total_rows, scroll, focused, theme);
}

/// Splits a multi-file unified patch on `diff --git ` headers and extracts each
/// section's destination path for per-file syntax highlighting.
fn split_patch_sections(patch: &str) -> Vec<(Option<&str>, &str)> {
    let mut starts: Vec<usize> = Vec::new();
    let mut offset = 0usize;
    for line in patch.split_inclusive('\n') {
        if line.starts_with("diff --git ") {
            starts.push(offset);
        }
        offset += line.len();
    }
    if starts.is_empty() {
        return vec![(None, patch)];
    }
    let mut sections = Vec::with_capacity(starts.len());
    if starts[0] > 0 {
        sections.push((None, &patch[..starts[0]]));
    }
    for (idx, &start) in starts.iter().enumerate() {
        let end = starts.get(idx + 1).copied().unwrap_or(patch.len());
        let slice = &patch[start..end];
        let path = extract_section_path(slice);
        sections.push((path, slice));
    }
    sections
}

fn extract_section_path(section: &str) -> Option<&str> {
    for line in section.lines().take(6) {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    let first = section.lines().next()?;
    let rest = first.strip_prefix("diff --git ")?;
    let b_part = rest.rsplit(" b/").next()?;
    let trimmed = b_part.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn build_pr_diff_projection(
    app: &App,
    theme: &crate::theme::Theme,
    inner_width: u16,
) -> (Vec<Line<'static>>, EffectiveDiffLayout, bool, u16) {
    let Some(pr) = app.selected_pr() else {
        return (
            vec![Line::from(Span::styled(
                "No pull request selected.",
                Style::default().fg(theme.muted),
            ))],
            EffectiveDiffLayout::Unified,
            true,
            0,
        );
    };
    let is_loading = app
        .latest_pr_diff_req
        .is_some_and(|id| app.in_flight.contains(&id));
    let Some(diff_data) = app.pr_diff.as_ref().filter(|d| d.number == pr.number) else {
        let msg = if is_loading {
            format!(
                "Loading PR #{} diff via `ord pr diff` (Esc to cancel)...",
                pr.number
            )
        } else {
            format!(
                "Press `d` or `Enter` to load diff for PR #{} via `ord pr diff`.",
                pr.number
            )
        };
        return (
            vec![Line::from(Span::styled(
                msg,
                Style::default().fg(theme.muted),
            ))],
            EffectiveDiffLayout::Unified,
            true,
            0,
        );
    };
    if diff_data.diff.trim().is_empty() {
        return (
            vec![Line::from(Span::styled(
                format!("No diff changes for PR #{}.", pr.number),
                Style::default().fg(theme.muted),
            ))],
            EffectiveDiffLayout::Unified,
            true,
            0,
        );
    }

    let sections = split_patch_sections(&diff_data.diff);
    let mut all_lines = Vec::new();
    let mut effective_layout = EffectiveDiffLayout::Unified;
    let mut paragraph_wrap = app.wrap_code;
    let mut paragraph_hscroll = if app.wrap_code {
        0
    } else {
        app.pr_diff_hscroll
    };

    for (path, section) in sections {
        let projected = project_patch_lines(
            section,
            path,
            theme,
            HunkRenderState::default(),
            app.diff_layout,
            inner_width,
            app.wrap_code,
            app.pr_diff_hscroll,
        );
        effective_layout = projected.effective_layout;
        paragraph_wrap = projected.paragraph_wrap;
        paragraph_hscroll = projected.paragraph_hscroll;
        all_lines.extend(projected.lines);
    }
    (
        all_lines,
        effective_layout,
        paragraph_wrap,
        paragraph_hscroll,
    )
}

fn build_pr_threads_lines<'a>(app: &'a App, theme: &crate::theme::Theme) -> Vec<Line<'a>> {
    let mut lines: Vec<Line<'a>> = Vec::new();
    let Some(pr) = app.selected_pr() else {
        lines.push(Line::from(Span::styled(
            "No pull request selected.",
            Style::default().fg(theme.muted),
        )));
        return lines;
    };
    let Some(comments) = app.pr_comments.as_ref().filter(|c| c.number == pr.number) else {
        let is_loading = app
            .latest_pr_comments_req
            .is_some_and(|id| app.in_flight.contains(&id));
        let msg = if is_loading {
            format!("Loading inline review threads for PR #{}...", pr.number)
        } else {
            format!(
                "Press `Enter` or `t` to load review threads for PR #{}.",
                pr.number
            )
        };
        lines.push(Line::from(Span::styled(
            msg,
            Style::default().fg(theme.muted),
        )));
        return lines;
    };

    lines.push(Line::from(Span::styled(
        format!(
            "Inline Review Threads for PR #{} ({} total) — j/k:select  a:reply  x:resolve/unresolve",
            pr.number,
            comments.threads.len()
        ),
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(""));

    if comments.threads.is_empty() {
        lines.push(Line::from(Span::styled(
            "No inline review threads on this pull request.",
            Style::default().fg(theme.muted),
        )));
        return lines;
    }

    let selected = app
        .pr_thread_selected
        .min(comments.threads.len().saturating_sub(1));
    for (idx, thread) in comments.threads.iter().enumerate() {
        let is_selected = idx == selected;
        let marker = if is_selected { "> " } else { "  " };
        let loc = match thread.line {
            Some(line) => format!("{}:{line}", sanitize_display(&thread.path)),
            None => sanitize_display(&thread.path).into_owned(),
        };
        let (state_label, state_color) = if thread.resolved {
            ("resolved", theme.success)
        } else {
            ("unresolved", theme.warning)
        };
        let id_suffix = match thread.id.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(id) => format!(" [id:{}]", sanitize_display(id)),
            None => " [no-id]".to_owned(),
        };
        let header_style = if is_selected {
            Style::default()
                .bg(theme.highlight_bg)
                .fg(theme.highlight_fg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        };
        let state_style = if is_selected {
            header_style
        } else {
            Style::default().fg(state_color)
        };
        lines.push(Line::from(vec![
            Span::styled(marker, header_style),
            Span::styled(format!("{loc} "), header_style),
            Span::styled(format!("[{state_label}]"), state_style),
            Span::styled(
                id_suffix,
                if is_selected {
                    header_style
                } else {
                    Style::default().fg(theme.muted)
                },
            ),
        ]));
        if thread.comments.is_empty() {
            lines.push(Line::from(Span::styled(
                "    (no comments)",
                Style::default().fg(theme.muted),
            )));
        } else {
            for c in &thread.comments {
                lines.push(Line::from(format!(
                    "    @{}: {}",
                    sanitize_display(&c.author),
                    sanitize_display(c.body.trim())
                )));
            }
        }
        lines.push(Line::from(""));
    }
    lines
}

/// Builds all sanitized lines for the `Tab::PullRequests` right-hand detail pane.
pub(crate) fn build_pr_detail_lines<'a>(
    app: &'a App,
    theme: &crate::theme::Theme,
) -> Vec<Line<'a>> {
    match app.pr_detail_view {
        PrDetailView::Diff => {
            let width = app.diff_right_pane_inner_width();
            build_pr_diff_projection(app, theme, width).0
        }
        PrDetailView::Threads => build_pr_threads_lines(app, theme),
        PrDetailView::Overview => build_pr_overview_lines(app, theme),
    }
}

fn build_pr_overview_lines<'a>(app: &'a App, theme: &crate::theme::Theme) -> Vec<Line<'a>> {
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
