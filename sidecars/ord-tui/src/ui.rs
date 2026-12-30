//! Ratatui rendering shell (header, footer, modals, and layout) for `ord-tui`.

use ratatui::layout::{Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, List, ListItem, ListState, Paragraph, Scrollbar, ScrollbarOrientation,
    ScrollbarState, Tabs, Wrap,
};
use ratatui::Frame;

use crate::app::{App, Tab};
use crate::modal::ActiveModal;
use crate::sanitize::sanitize_display;
use crate::ui_conflicts;
use crate::ui_modals::{render_help_modal_with_cache, render_modal_with_cache};
use crate::ui_pr;
use crate::ui_views;
use crate::ui_workspaces;

/// Renders the entire `ord-tui` screen for the current `App` state.
pub fn draw(frame: &mut Frame<'_>, app: &App) {
    app.mouse.layout.borrow_mut().clear();
    if !matches!(app.modal, Some(ActiveModal::Picker(_))) {
        app.mouse.picker_scroll_offset.set(0);
    }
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
        render_help_modal_with_cache(frame, &mut app.mouse.layout.borrow_mut());
    } else if let Some(modal) = &app.modal {
        render_modal_with_cache(
            frame,
            modal,
            app.spinner_tick,
            &app.mouse.picker_scroll_offset,
            &mut app.mouse.layout.borrow_mut(),
        );
    }
}

pub(crate) fn record_split_panes(app: &App, left: Rect, right: Option<Rect>) {
    let mut layout = app.mouse.layout.borrow_mut();
    layout.left_pane = Some(left);
    layout.right_pane = right;
}

pub(crate) fn split_detail_panes(app: &App, area: Rect, left_width: u16) -> [Rect; 2] {
    let panes = Layout::horizontal([
        Constraint::Percentage(left_width),
        Constraint::Percentage(100 - left_width),
    ])
    .areas(area);
    record_split_panes(app, panes[0], Some(panes[1]));
    panes
}

pub(crate) fn render_tab_list<'a>(
    frame: &mut Frame<'_>,
    app: &App,
    tab: Tab,
    area: Rect,
    items: Vec<ListItem<'a>>,
    selected: Option<usize>,
    block: Block<'a>,
) {
    let inner = block.inner(area);
    let mut list_state = ListState::default()
        .with_offset(app.mouse.list_scroll_offsets[tab.index()].get())
        .with_selected(selected);
    let list = List::new(items).block(block).highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_stateful_widget(list, area, &mut list_state);
    app.mouse.list_scroll_offsets[tab.index()].set(list_state.offset());
    if selected.is_some() {
        app.mouse.layout.borrow_mut().list_inner_area = Some(inner);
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

pub(crate) fn render_scrollable_code_paragraph<'a>(
    frame: &mut Frame<'_>,
    area: Rect,
    title: impl Into<Line<'a>>,
    lines: Vec<Line<'a>>,
    scroll: (u16, u16),
    focused: bool,
    wrap_code: bool,
) {
    let content_len = lines.len();
    let clamped = clamp_scroll_for_area(scroll.0, content_len, area);
    let paragraph = crate::ui_diff::build_code_paragraph(
        lines,
        pane_block(title, focused),
        clamped,
        scroll.1,
        wrap_code,
    );
    frame.render_widget(paragraph, area);
    render_vertical_scrollbar(frame, area, content_len, clamped, focused);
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
    if app.has_in_flight_remote() {
        header_spans.push(Span::styled(
            "[Remote... Esc] ",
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

    let block = Block::default()
        .borders(Borders::ALL)
        .title(Line::from(header_spans));
    let inner = block.inner(area);
    let pad_width: u16 = if tight_padding { 0 } else { 1 };
    let divider_width: u16 = 1;
    let mut cursor_x = inner.x;
    {
        let mut layout = app.mouse.layout.borrow_mut();
        for (idx, tab) in Tab::ALL.iter().copied().enumerate() {
            if cursor_x >= inner.right() {
                break;
            }
            let title = if use_compact {
                tab.compact_title()
            } else {
                tab.title()
            };
            let tab_w = (title.len() as u16)
                .saturating_add(pad_width.saturating_mul(2))
                .min(inner.right().saturating_sub(cursor_x));
            if tab_w > 0 && inner.height > 0 {
                layout
                    .tab_rects
                    .push((tab, Rect::new(cursor_x, inner.y, tab_w, inner.height)));
            }
            cursor_x = cursor_x.saturating_add(tab_w);
            if idx + 1 < Tab::ALL.len() {
                cursor_x = cursor_x.saturating_add(divider_width);
            }
        }
    }

    let mut tabs = Tabs::new(titles)
        .block(block)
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
            let inner_width = area.width.saturating_sub(2);
            let mut first_line = prefix_spans;
            first_line.push(Span::raw(footer_hints(app.active_tab, inner_width)));
            vec![Line::from(first_line)]
        }
    };

    let footer = Paragraph::new(lines).block(block);
    frame.render_widget(footer, area);
}

fn footer_hints(tab: Tab, inner_width: u16) -> &'static str {
    match tab {
        Tab::PullRequests => {
            if inner_width >= 97 {
                "1-9,0,-/[/]: Tabs | PR: K:Check y:Sync o:Checkout N:Create M:Ready | r: Forge | ?: Help | q: Quit"
            } else {
                "1-9,0,-:Tabs | PR K:Chk y:Sync o:Out N:New M:Rdy | r:Forge | ?:Help | q:Quit"
            }
        }
        Tab::Status => {
            if inner_width >= 91 {
                "1-9,0,-/[/]: Tabs | F/p/P/Y/y: Remote/Git | z/M/L/v/X: Ops | r: Refresh | ?: Help | q: Quit"
            } else {
                "1-9,0,-:Tabs | F/p/P/Y/y:Git | z/M/L/v/X:Ops | r:Refresh | ?:Help | q:Quit"
            }
        }
        Tab::Log => {
            if inner_width >= 89 {
                "1-9,0,-/[/]: Tabs | F/p/P/Y/y: Remote/Git | z/M/L/v: Ops | r: Refresh | ?: Help | q: Quit"
            } else {
                "1-9,0,-:Tabs | F/p/P/Y/y:Git | z/M/L/v:Ops | r:Refresh | ?:Help | q:Quit"
            }
        }
        _ => "1-9,0,-/[/]: Tabs | F/p/P/Y/y: Remote/Git | r: Refresh | ?: Help | q: Quit",
    }
}
