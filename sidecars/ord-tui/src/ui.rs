//! Ratatui rendering shell (header, footer, modals, and layout) for `ord-tui`.

use ratatui::layout::{Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Tabs, Wrap,
};
use ratatui::Frame;

use crate::app::{App, Tab};
use crate::sanitize::sanitize_display;
use crate::ui_conflicts;
use crate::ui_modals::{render_help_modal, render_modal};
use crate::ui_pr;
use crate::ui_views;
use crate::ui_workspaces;

/// Renders the entire `ord-tui` screen for the current `App` state.
pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let footer_height = if !app.filter_editing
        && app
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

    app.viewport_height
        .set(chunks[1].height.saturating_sub(2).max(1));

    render_tabs(frame, app, chunks[0]);
    match app.active_tab {
        Tab::Status => ui_views::render_status(frame, app, chunks[1]),
        Tab::Log => ui_views::render_log(frame, app, chunks[1]),
        Tab::Diff => ui_views::render_diff(frame, app, chunks[1]),
        Tab::Blame => ui_views::render_blame(frame, app, chunks[1]),
        Tab::Evolog => ui_views::render_evolog(frame, app, chunks[1]),
        Tab::Conflicts => ui_conflicts::render_conflicts(frame, app, chunks[1]),
        Tab::Agents => ui_views::render_agents(frame, app, chunks[1]),
        Tab::ProofAndWaves => ui_views::render_proof_and_waves(frame, app, chunks[1]),
        Tab::PullRequests => ui_pr::render_pull_requests(frame, app, chunks[1]),
        Tab::Workspaces => ui_workspaces::render_workspaces(frame, app, chunks[1]),
        Tab::Oplog => ui_views::render_oplog(frame, app, chunks[1]),
    }
    render_footer(frame, app, chunks[2]);

    if app.show_help {
        render_help_modal(frame);
    } else if let Some(modal) = &app.modal {
        render_modal(frame, modal, app.spinner_tick);
    }
}

pub(crate) fn pane_block<'a>(title: impl Into<Line<'a>>, focused: bool) -> Block<'a> {
    let border_style = if focused {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .title(title)
}

pub(crate) fn clamp_scroll_for_area(scroll: u16, content_len: usize, area: Rect) -> u16 {
    let viewport = usize::from(area.height.saturating_sub(2).max(1));
    let max_scroll = content_len
        .saturating_sub(viewport)
        .min(usize::from(u16::MAX)) as u16;
    scroll.min(max_scroll)
}

pub(crate) fn render_vertical_scrollbar(
    frame: &mut Frame<'_>,
    area: Rect,
    content_len: usize,
    scroll: u16,
    focused: bool,
) {
    if area.height < 3 || area.width == 0 {
        return;
    }
    let viewport = usize::from(area.height.saturating_sub(2).max(1));
    if content_len <= viewport {
        return;
    }
    let max_scroll = content_len.saturating_sub(viewport);
    let position = usize::from(scroll).min(max_scroll);
    let color = if focused {
        Color::Cyan
    } else {
        Color::DarkGray
    };
    let scrollbar =
        Scrollbar::new(ScrollbarOrientation::VerticalRight).style(Style::default().fg(color));
    let mut state = ScrollbarState::new(max_scroll.saturating_add(1))
        .position(position)
        .viewport_content_length(viewport);
    frame.render_stateful_widget(
        scrollbar,
        area.inner(Margin {
            vertical: 1,
            horizontal: 0,
        }),
        &mut state,
    );
}

pub(crate) fn render_scrollable_paragraph<'a>(
    frame: &mut Frame<'_>,
    area: Rect,
    title: impl Into<Line<'a>>,
    lines: Vec<Line<'a>>,
    scroll: u16,
    focused: bool,
    wrap: bool,
) {
    let content_len = lines.len();
    let clamped = clamp_scroll_for_area(scroll, content_len, area);
    let mut paragraph = Paragraph::new(lines)
        .block(pane_block(title, focused))
        .scroll((clamped, 0));
    if wrap {
        paragraph = paragraph.wrap(Wrap { trim: false });
    }
    frame.render_widget(paragraph, area);
    render_vertical_scrollbar(frame, area, content_len, clamped, focused);
}

pub(crate) fn list_highlight_style() -> Style {
    Style::default()
        .bg(Color::DarkGray)
        .add_modifier(Modifier::BOLD)
}

pub(crate) fn format_list_title(base: &str, filter: &str, shown: usize, total: usize) -> String {
    if filter.is_empty() {
        format!(" {base} ")
    } else {
        format!(" {base} [/{} ({shown}/{total})] ", sanitize_display(filter))
    }
}

fn render_tabs(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let use_compact = area.width < 104;
    let tight_padding = area.width < 126;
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
    let change = if app.status.working_copy_prefix.is_empty() {
        std::borrow::Cow::Borrowed("-")
    } else {
        sanitize_display(&app.status.working_copy_prefix)
    };

    let mut header_spans = vec![Span::raw(format!(
        " Ordinality TUI  [{}]  Change: {} ",
        sanitize_display(&repo_dir),
        change
    ))];
    if app.is_git_remote_loading() {
        header_spans.push(Span::styled(
            "[Git... Ctrl+x] ",
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        ));
    } else if app.is_loading() {
        header_spans.push(Span::styled(
            "[Loading...] ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let mut tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(Line::from(header_spans)),
        )
        .select(app.active_tab.index())
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );
    if tight_padding {
        tabs = tabs.padding("", "").divider("|");
    }
    frame.render_widget(tabs, area);
}

fn render_footer(frame: &mut Frame<'_>, app: &App, area: Rect) {
    if app.filter_editing {
        let query = sanitize_display(app.active_filter());
        let text = Line::from(vec![
            Span::styled(
                "FILTER: ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("/{query}_")),
            Span::styled(
                "  (Enter: keep | Esc: clear | Ctrl+c: quit)",
                Style::default().fg(Color::DarkGray),
            ),
        ]);
        let footer = Paragraph::new(text).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        );
        frame.render_widget(footer, area);
        return;
    }

    let mut block = Block::default().borders(Borders::ALL);
    let mut prefix_spans = Vec::new();
    if app.is_loading() {
        prefix_spans.push(Span::styled(
            "[Loading...] ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let lines: Vec<Line<'_>> = match &app.banner {
        Some(banner) if banner.is_error => {
            let extra_errors = app.total_error_count().saturating_sub(1);
            if extra_errors > 0 {
                block = block.title(format!(" +{extra_errors} more "));
            }
            let mut first_line = prefix_spans;
            first_line.push(Span::styled(
                "ERROR: ",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ));
            first_line.push(Span::raw(sanitize_display(&banner.message)));
            let mut out = vec![Line::from(first_line)];
            if let Some(hint) = banner.hint.as_deref() {
                out.push(Line::from(vec![
                    Span::styled("Hint: ", Style::default().fg(Color::Yellow)),
                    Span::raw(sanitize_display(hint)),
                ]));
            }
            out
        }
        Some(banner) => {
            let mut first_line = prefix_spans;
            first_line.push(Span::styled("INFO: ", Style::default().fg(Color::Green)));
            first_line.push(Span::raw(sanitize_display(&banner.message)));
            vec![Line::from(first_line)]
        }
        None => {
            let mut first_line = prefix_spans;
            first_line.push(Span::raw(
                "1-9,0,-/[/]: Tabs | F/p/P/Y/y: Remote/Git | z/M/L/v/X: Ops | r: Refresh | ?: Help | q: Quit",
            ));
            vec![Line::from(first_line)]
        }
    };

    let footer = Paragraph::new(lines).block(block);
    frame.render_widget(footer, area);
}
