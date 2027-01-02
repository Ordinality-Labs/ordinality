//! Split-view renderer for `Tab::Conflicts` backed by `ord resolve --list` and `--show` JSON.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::ListItem;
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::sanitize::sanitize_display;
use crate::theme::Theme;
use crate::ui::{format_list_title, pane_block, record_split_panes, render_tab_list};
use crate::ui_conflicts_split::{
    project_conflict_preview as project_conflict_preview_inner, EffectiveConflictLayout,
    ProjectedConflict,
};
use crate::ui_diff::{code_view_mode_indicator, render_code_pane};

/// Projects the active `Tab::Conflicts` preview into styled Ratatui lines and
/// exact visual hunk row offsets for `inner_width`.
pub(crate) fn project_conflict_preview(
    app: &App,
    theme: &Theme,
    inner_width: u16,
) -> ProjectedConflict {
    project_conflict_preview_inner(app, theme, inner_width)
}

pub(crate) fn render_conflicts(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(area);
    record_split_panes(app, panes[0], Some(panes[1]));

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
            Style::default().fg(theme.success),
        ))]
    } else if filtered.is_empty() {
        vec![ListItem::new("No matching conflicts.")]
    } else {
        filtered
            .iter()
            .map(|&idx| {
                let c = &app.conflicts.conflicts[idx];
                let mod_tag = if c.modified_on_disk {
                    " [modified on disk]"
                } else {
                    ""
                };
                let multi_tag = if c.multi_sided { " [multi-sided]" } else { "" };
                let hunk_tag = match c.hunk_count {
                    Some(1) => ", 1 hunk".to_owned(),
                    Some(n) => format!(", {n} hunks"),
                    None => String::new(),
                };
                let sides_summary = if c.sides.is_empty() {
                    "-".to_owned()
                } else {
                    c.sides
                        .iter()
                        .map(|s| {
                            format!(
                                "{}: {}",
                                sanitize_display(&s.label),
                                sanitize_display(&s.display_summary())
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", sanitize_display(&c.kind)),
                        Style::default()
                            .fg(theme.error)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(sanitize_display(&c.path)),
                    Span::styled(
                        format!(
                            " (origin: {}{hunk_tag}; {sides_summary}){multi_tag}{mod_tag}",
                            sanitize_display(c.origin.as_deref().unwrap_or("-")),
                        ),
                        Style::default().fg(theme.muted),
                    ),
                ]))
            })
            .collect()
    };

    let title = format_list_title(
        "Active Conflicts (h: Take Hunk, t: Take File, m: Mark Resolved, n/N: Hunk)",
        filter,
        filtered.len(),
        app.conflicts.conflicts.len(),
    );
    render_tab_list(
        frame,
        app,
        Tab::Conflicts,
        panes[0],
        items,
        (!filtered.is_empty()).then_some(app.conflict_selected),
        pane_block(title, app.focused_pane == PaneFocus::Left, theme),
    );

    let inner_width = panes[1].width.saturating_sub(2).max(1);
    let projected = project_conflict_preview(app, theme, inner_width);

    let layout_label = match projected.effective_layout {
        EffectiveConflictLayout::Unified => "Conflict Preview",
        EffectiveConflictLayout::SideBySide => "Conflict Preview [Split]",
        EffectiveConflictLayout::UnifiedNarrowFallback => "Conflict Preview [Narrow]",
        EffectiveConflictLayout::UnifiedMultiSidedFallback => "Conflict Preview [Multi-sided]",
        EffectiveConflictLayout::UnifiedMalformedFallback => "Conflict Preview [Fallback]",
    };
    let loading = if app.is_conflict_preview_loading() {
        " [Loading...]"
    } else {
        ""
    };
    let mode = code_view_mode_indicator(app.wrap_code, app.conflict_hscroll);
    let toggle_key = app.keymap.label(crate::keymap::Action::ToggleDiffLayout);
    let wrap_key = app.keymap.label(crate::keymap::Action::ToggleWrap);
    let preview_title =
        format!(" {layout_label}{loading}{mode} ({toggle_key}:view {wrap_key}:wrap) ");
    render_code_pane(
        frame,
        app,
        PaneFocus::Right,
        panes[1],
        preview_title,
        projected.lines,
        (app.conflict_scroll, projected.paragraph_hscroll),
        projected.paragraph_wrap,
        Some(app.pane_search(Tab::Conflicts)),
    );
}

/// Builds all sanitized lines for the `Tab::Conflicts` right-hand preview pane.
pub(crate) fn build_conflict_preview_lines(app: &App, theme: &Theme) -> Vec<Line<'static>> {
    project_conflict_preview(app, theme, app.diff_right_pane_inner_width()).lines
}
