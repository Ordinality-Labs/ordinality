//! Stacked Repository Summary + unified File Diff Preview renderer helpers for `Tab::Status`.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::app::App;
use crate::app_status_preview::StatusDiffPreview;
use crate::config::DiffLayout;
use crate::sanitize::sanitize_display;
use crate::theme::Theme;
use crate::ui_diff::HunkRenderState;
use crate::ui_diff_split::project_patch_lines;

/// Minimum vertical height (including top/bottom borders) reserved for the compact summary pane.
pub(crate) const MIN_STATUS_SUMMARY_HEIGHT: u16 = 4;
/// Minimum vertical height (including top/bottom borders) required to show the diff preview pane.
pub(crate) const MIN_STATUS_PREVIEW_HEIGHT: u16 = 5;
/// Maximum vertical height (including borders) allowed for the compact summary when stacked.
const MAX_COMPACT_SUMMARY_HEIGHT: u16 = 8;

/// Splits the `Tab::Status` right pane vertically into `(summary_area, preview_area)`.
///
/// Returns `None` when `area.height` is too short to retain both a compact summary and
/// a usable diff preview, allowing `render_status` to collapse cleanly to the summary.
pub(crate) fn split_status_right_pane(
    area: Rect,
    summary_content_rows: usize,
) -> Option<[Rect; 2]> {
    let min_total = MIN_STATUS_SUMMARY_HEIGHT.saturating_add(MIN_STATUS_PREVIEW_HEIGHT);
    if area.height < min_total {
        return None;
    }
    let max_summary_h = area
        .height
        .saturating_sub(MIN_STATUS_PREVIEW_HEIGHT)
        .min(MAX_COMPACT_SUMMARY_HEIGHT);
    let desired_summary_h =
        u16::try_from(summary_content_rows.saturating_add(2)).unwrap_or(u16::MAX);
    let summary_h = desired_summary_h.clamp(MIN_STATUS_SUMMARY_HEIGHT, max_summary_h);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(summary_h),
            Constraint::Min(MIN_STATUS_PREVIEW_HEIGHT),
        ])
        .split(area);
    Some([chunks[0], chunks[1]])
}

/// Builds compact Repository Summary lines displayed above the inline diff preview on `Tab::Status`.
///
/// Preserves Change ID, Parent, Conflict count, Rescue count, optional Git bridge status,
/// and any warnings while minimizing vertical footprint.
pub(crate) fn build_status_compact_summary_lines<'a>(app: &'a App, theme: &Theme) -> Vec<Line<'a>> {
    let wc = if app.status.working_copy.is_empty() {
        std::borrow::Cow::Borrowed("-")
    } else {
        sanitize_display(&app.status.working_copy)
    };
    let parent = sanitize_display(app.status.parent.as_deref().unwrap_or("(root)"));

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Change: ", Style::default().fg(theme.accent)),
            Span::raw(wc),
            Span::styled("  Parent: ", Style::default().fg(theme.accent)),
            Span::raw(parent),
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
            Span::styled("  Rescues: ", Style::default().fg(theme.accent)),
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
            Span::styled("Git: ", Style::default().fg(theme.accent)),
            Span::raw(format!(
                "{} ({})",
                sanitize_display(&git.status),
                head_desc.trim()
            )),
        ]));
    }

    if !app.status.warnings.is_empty() {
        let count = app.status.warnings.len();
        let first = sanitize_display(&app.status.warnings[0]);
        let suffix = if count > 1 {
            format!(" (+{} more)", count - 1)
        } else {
            String::new()
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("Warnings ({count}): "),
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("{first}{suffix}")),
        ]));
    }

    lines
}

/// Builds the sanitized unified diff preview lines for the currently selected `Tab::Status` file.
pub(crate) fn build_status_preview_lines(
    app: &App,
    theme: &Theme,
    inner_width: u16,
) -> Vec<Line<'static>> {
    let Some(change) = app.selected_status_change() else {
        return vec![Line::from(Span::styled(
            "No matching file selected.",
            Style::default().fg(theme.muted),
        ))];
    };
    let selected_path = change.path.as_str();
    let safe_path = sanitize_display(selected_path).into_owned();

    match &app.status_preview {
        StatusDiffPreview::Loading { path } if path == selected_path => {
            vec![Line::from(Span::styled(
                format!("Loading diff preview for {safe_path}..."),
                Style::default().fg(theme.muted),
            ))]
        }
        StatusDiffPreview::Error { path, message } if path == selected_path => {
            let safe_msg = sanitize_display(message).into_owned();
            vec![
                Line::from(Span::styled(
                    format!("Diff preview failed for {safe_path}:"),
                    Style::default()
                        .fg(theme.error)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(safe_msg, Style::default().fg(theme.muted))),
            ]
        }
        StatusDiffPreview::Loaded { path, data } if path == selected_path => {
            let file = data
                .files
                .iter()
                .find(|f| f.path == selected_path)
                .or_else(|| data.files.first());
            match file {
                Some(file) if file.binary => vec![Line::from(Span::styled(
                    format!("Binary file changed ({})", sanitize_display(&file.path)),
                    Style::default().fg(theme.muted),
                ))],
                Some(file) => match &file.patch {
                    Some(patch) if !patch.trim().is_empty() => {
                        project_patch_lines(
                            patch,
                            Some(file.path.as_str()),
                            theme,
                            HunkRenderState::default(),
                            DiffLayout::Unified,
                            inner_width,
                            app.wrap_code,
                            app.status_hscroll,
                        )
                        .lines
                    }
                    _ => vec![Line::from(Span::styled(
                        format!(
                            "No textual diff for {} (empty patch).",
                            sanitize_display(&file.path)
                        ),
                        Style::default().fg(theme.muted),
                    ))],
                },
                None => vec![Line::from(Span::styled(
                    format!("No diff changes for {safe_path}."),
                    Style::default().fg(theme.muted),
                ))],
            }
        }
        _ if app.is_status_preview_loading() => {
            vec![Line::from(Span::styled(
                format!("Loading diff preview for {safe_path}..."),
                Style::default().fg(theme.muted),
            ))]
        }
        _ => {
            vec![Line::from(Span::styled(
                format!("Diff preview pending for {safe_path} (press Enter for full Diff)."),
                Style::default().fg(theme.muted),
            ))]
        }
    }
}
