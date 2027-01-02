//! Stacked Entry Metadata + unified Interdiff Preview renderer helpers for `Tab::Evolog`.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::app::{App, Tab, TabLoadState};
use crate::app_evolog_preview::{evolog_entry_diff_target, EvologDiffPreview};
use crate::config::DiffLayout;
use crate::model::{short_id, DiffFile};
use crate::sanitize::sanitize_display;
use crate::theme::Theme;
use crate::ui_diff::HunkRenderState;
use crate::ui_diff_split::project_patch_lines;

/// Minimum vertical height (including top/bottom borders) reserved for the Entry Metadata pane.
pub(crate) const MIN_EVOLOG_METADATA_HEIGHT: u16 = 4;
/// Minimum vertical height (including top/bottom borders) required to show the interdiff preview.
pub(crate) const MIN_EVOLOG_PREVIEW_HEIGHT: u16 = 5;
/// Maximum vertical height (including borders) allowed for the Entry Metadata pane when stacked.
const MAX_EVOLOG_METADATA_HEIGHT: u16 = 12;

/// Splits the `Tab::Evolog` right pane vertically into `(metadata_area, preview_area)`.
///
/// Returns `None` when `area.height` is too short to retain both the metadata summary and
/// a usable interdiff preview, allowing `render_evolog` to collapse cleanly to the full
/// scrollable metadata view.
pub(crate) fn split_evolog_right_pane(
    area: Rect,
    metadata_content_rows: usize,
) -> Option<[Rect; 2]> {
    let min_total = MIN_EVOLOG_METADATA_HEIGHT.saturating_add(MIN_EVOLOG_PREVIEW_HEIGHT);
    if area.height < min_total {
        return None;
    }
    let max_meta_h = area
        .height
        .saturating_sub(MIN_EVOLOG_PREVIEW_HEIGHT)
        .min(MAX_EVOLOG_METADATA_HEIGHT);
    let desired_meta_h = u16::try_from(metadata_content_rows.saturating_add(2)).unwrap_or(u16::MAX);
    let meta_h = desired_meta_h.clamp(MIN_EVOLOG_METADATA_HEIGHT, max_meta_h);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(meta_h),
            Constraint::Min(MIN_EVOLOG_PREVIEW_HEIGHT),
        ])
        .split(area);
    Some([chunks[0], chunks[1]])
}

/// Builds full sanitized `EvologEntry` metadata lines for the upper right pane
/// (and the full scrollable fallback on short terminals).
pub(crate) fn build_evolog_metadata_lines(app: &App, theme: &Theme) -> Vec<Line<'static>> {
    let Some(entry) = app.selected_evolog_entry() else {
        let msg = if app.tab_states[Tab::Evolog.index()] == TabLoadState::Loading {
            "Loading evolution log..."
        } else if app.evolog.entries.is_empty() {
            "No evolution log entries."
        } else {
            "No matching evolution log entry selected."
        };
        return vec![Line::from(Span::styled(
            msg,
            Style::default().fg(theme.muted),
        ))];
    };

    let mut change_spans = vec![
        Span::styled("Change ID: ", Style::default().fg(theme.accent)),
        Span::raw(sanitize_display(&entry.change_id).into_owned()),
    ];
    if entry.is_working_copy {
        change_spans.push(Span::styled(
            "  [@ working copy]",
            Style::default()
                .fg(theme.success)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        change_spans.push(Span::styled(
            "  [snapshot]",
            Style::default().fg(theme.muted),
        ));
    }

    let op_type = sanitize_display(entry.op_type.as_deref().unwrap_or("-")).into_owned();
    let op_id = sanitize_display(entry.op_id.as_deref().unwrap_or("-")).into_owned();

    let mut lines = vec![
        Line::from(change_spans),
        Line::from(vec![
            Span::styled("Revision:  ", Style::default().fg(theme.accent)),
            Span::styled(
                sanitize_display(&entry.revision).into_owned(),
                Style::default().fg(theme.revision_id),
            ),
        ]),
        Line::from(vec![
            Span::styled("Op:        ", Style::default().fg(theme.accent)),
            Span::styled(format!("[{op_type}] "), Style::default().fg(theme.success)),
            Span::raw(op_id),
        ]),
        Line::from(vec![
            Span::styled("Signer:    ", Style::default().fg(theme.accent)),
            Span::raw(sanitize_display(&entry.signer).into_owned()),
            Span::styled("  Time: ", Style::default().fg(theme.accent)),
            Span::styled(
                sanitize_display(&entry.timestamp).into_owned(),
                Style::default().fg(theme.muted),
            ),
        ]),
    ];

    if !entry.tags.is_empty() {
        let tags = entry
            .tags
            .iter()
            .map(|t| sanitize_display(t).into_owned())
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(Line::from(vec![
            Span::styled("Tags:      ", Style::default().fg(theme.accent)),
            Span::styled(tags, Style::default().fg(theme.warning)),
        ]));
    }

    let preds = if entry.predecessors.is_empty() {
        "(none)".to_owned()
    } else {
        entry
            .predecessors
            .iter()
            .map(|p| sanitize_display(p).into_owned())
            .collect::<Vec<_>>()
            .join(", ")
    };
    lines.push(Line::from(vec![
        Span::styled("Predecessors: ", Style::default().fg(theme.accent)),
        Span::raw(preds),
    ]));

    if entry.description.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("Description: ", Style::default().fg(theme.accent)),
            Span::styled("(no description)", Style::default().fg(theme.muted)),
        ]));
    } else {
        let mut desc_lines = entry.description.lines();
        if let Some(first) = desc_lines.next() {
            lines.push(Line::from(vec![
                Span::styled("Description: ", Style::default().fg(theme.accent)),
                Span::raw(sanitize_display(first).into_owned()),
            ]));
        }
        for cont in desc_lines {
            lines.push(Line::from(format!("  {}", sanitize_display(cont))));
        }
    }

    lines
}

fn format_file_header_line(file: &DiffFile, theme: &Theme) -> Line<'static> {
    let (badge, color) = match file.change.as_str() {
        "added" => ("A", theme.diff_added),
        "deleted" => ("D", theme.diff_deleted),
        "modified" => ("M", theme.warning),
        "renamed" => ("R", theme.accent),
        _ => ("?", theme.graph),
    };
    let safe_path = sanitize_display(&file.path).into_owned();
    let mut spans = vec![
        Span::styled(
            format!("== [{badge}] "),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            safe_path,
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if let Some(old_path) = &file.old_path {
        spans.push(Span::styled(
            format!(" (from {})", sanitize_display(old_path)),
            Style::default().fg(theme.muted),
        ));
    }
    if file.binary {
        spans.push(Span::styled(" [binary]", Style::default().fg(theme.muted)));
    } else if file.insertions.is_some() || file.deletions.is_some() {
        let ins = file.insertions.unwrap_or(0);
        let del = file.deletions.unwrap_or(0);
        spans.push(Span::styled(
            format!(" (+{ins}/-{del})"),
            Style::default().fg(theme.muted),
        ));
    }
    spans.push(Span::styled(" ==", Style::default().fg(theme.muted)));
    Line::from(spans)
}

fn preview_target_label(revision: &str, predecessor: Option<&str>) -> String {
    match predecessor {
        Some(from) => format!(
            "{}..{}",
            sanitize_display(short_id(from, 8)),
            sanitize_display(short_id(revision, 8))
        ),
        None => sanitize_display(short_id(revision, 8)).into_owned(),
    }
}

/// Builds the sanitized unified interdiff preview lines for the currently selected `Tab::Evolog` entry.
pub(crate) fn build_evolog_preview_lines(
    app: &App,
    theme: &Theme,
    inner_width: u16,
) -> Vec<Line<'static>> {
    let Some(entry) = app.selected_evolog_entry() else {
        return vec![Line::from(Span::styled(
            "No evolution log entry selected.",
            Style::default().fg(theme.muted),
        ))];
    };
    let (selected_rev, selected_pred) = evolog_entry_diff_target(entry);
    let label = preview_target_label(&selected_rev, selected_pred.as_deref());

    match &app.evolog_preview {
        EvologDiffPreview::Loading {
            revision,
            predecessor,
        } if *revision == selected_rev && *predecessor == selected_pred => {
            vec![Line::from(Span::styled(
                format!("Loading interdiff preview for {label}..."),
                Style::default().fg(theme.muted),
            ))]
        }
        EvologDiffPreview::Error {
            revision,
            predecessor,
            message,
        } if *revision == selected_rev && *predecessor == selected_pred => {
            let safe_msg = sanitize_display(message).into_owned();
            vec![
                Line::from(Span::styled(
                    format!("Interdiff preview failed for {label}:"),
                    Style::default()
                        .fg(theme.error)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(safe_msg, Style::default().fg(theme.muted))),
            ]
        }
        EvologDiffPreview::Loaded {
            revision,
            predecessor,
            data,
        } if *revision == selected_rev && *predecessor == selected_pred => {
            if data.files.is_empty() {
                return vec![Line::from(Span::styled(
                    format!("No file changes in {label}."),
                    Style::default().fg(theme.muted),
                ))];
            }
            let mut lines = Vec::new();
            for (idx, file) in data.files.iter().enumerate() {
                if idx > 0 {
                    lines.push(Line::from(""));
                }
                lines.push(format_file_header_line(file, theme));
                if file.binary {
                    lines.push(Line::from(Span::styled(
                        format!("Binary file changed ({})", sanitize_display(&file.path)),
                        Style::default().fg(theme.muted),
                    )));
                } else if let Some(patch) = &file.patch
                    && !patch.trim().is_empty()
                {
                    let projected = project_patch_lines(
                        patch,
                        Some(file.path.as_str()),
                        theme,
                        HunkRenderState::default(),
                        DiffLayout::Unified,
                        inner_width,
                        app.wrap_code,
                        app.evolog_hscroll,
                    );
                    lines.extend(projected.lines);
                } else {
                    lines.push(Line::from(Span::styled(
                        format!(
                            "No textual diff for {} (empty patch).",
                            sanitize_display(&file.path)
                        ),
                        Style::default().fg(theme.muted),
                    )));
                }
            }
            lines
        }
        _ if app.is_evolog_preview_loading() => {
            vec![Line::from(Span::styled(
                format!("Loading interdiff preview for {label}..."),
                Style::default().fg(theme.muted),
            ))]
        }
        _ => {
            vec![Line::from(Span::styled(
                format!("Interdiff preview pending for {label} (press Enter for full Diff)."),
                Style::default().fg(theme.muted),
            ))]
        }
    }
}

/// Builds the exact lines rendered in the scrollable right-hand pane of `Tab::Evolog`
/// (the interdiff preview when stacked, or the full metadata view when collapsed/empty).
pub(crate) fn build_evolog_right_pane_lines(app: &App, theme: &Theme) -> Vec<Line<'static>> {
    if app.evolog_uses_preview_pane() {
        build_evolog_preview_lines(app, theme, app.diff_right_pane_inner_width())
    } else {
        build_evolog_metadata_lines(app, theme)
    }
}

/// Formats the title for the `Tab::Evolog` inline interdiff preview panel.
pub(crate) fn format_evolog_preview_title(app: &App, mode_indicator: &str) -> String {
    match app.selected_evolog_entry() {
        Some(entry) => {
            let (rev, pred) = evolog_entry_diff_target(entry);
            let label = preview_target_label(&rev, pred.as_deref());
            let kind = if pred.is_some() { "Interdiff" } else { "Diff" };
            format!(" {kind} Preview: {label}{mode_indicator} ")
        }
        None => format!(" Interdiff Preview{mode_indicator} "),
    }
}
