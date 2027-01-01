//! Ratatui rendering shell (header, footer, modals, and layout) for `ord-tui`.

use ratatui::layout::{Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, List, ListItem, ListState, Paragraph, Scrollbar, ScrollbarOrientation,
    ScrollbarState, Tabs, Wrap,
};
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab};
use crate::modal::ActiveModal;
use crate::pane_search::{append_search_title, highlight_lines_for_search, PaneSearchState};
use crate::sanitize::sanitize_display;
use crate::theme::Theme;
use crate::ui_blame;
use crate::ui_conflicts;
use crate::ui_detail_lines;
use crate::ui_diff;
use crate::ui_modals::{
    render_error_inspector_modal_with_cache, render_help_modal_with_cache, render_modal_with_cache,
    wrapped_lines_rows,
};
use crate::ui_oplog;
use crate::ui_pr;
use crate::ui_views;
use crate::ui_workspaces;

/// Builds the exact sanitized Ratatui [`Line`]s rendered in the right-hand pane
/// of `tab` so in-pane search matching and highlighting stay 1:1 aligned.
pub(crate) fn right_pane_lines_for_tab<'a>(app: &'a App, tab: Tab) -> Vec<Line<'a>> {
    let theme = &app.theme;
    match tab {
        Tab::Status => ui_detail_lines::build_status_detail_lines(app, theme),
        Tab::Log => ui_detail_lines::build_log_detail_lines(app, theme),
        Tab::Diff => ui_diff::build_selected_diff_patch_lines(app, theme),
        Tab::Blame => ui_blame::build_blame_lines(app, theme),
        Tab::Evolog => Vec::new(),
        Tab::Conflicts => ui_conflicts::build_conflict_preview_lines(app, theme),
        Tab::Agents => ui_detail_lines::build_agent_detail_lines(app, theme),
        Tab::ProofAndWaves => ui_detail_lines::build_waves_detail_lines(app, theme),
        Tab::PullRequests => ui_pr::build_pr_detail_lines(app, theme),
        Tab::Workspaces => ui_workspaces::build_workspaces_detail_lines(app, theme),
        Tab::Oplog => ui_oplog::build_oplog_detail_lines(app, theme),
    }
}

/// Renders the entire `ord-tui` screen for the current `App` state.
pub fn draw(frame: &mut Frame<'_>, app: &App) {
    app.mouse.layout.borrow_mut().clear();
    if !matches!(
        app.modal,
        Some(ActiveModal::Picker(_) | ActiveModal::CommandPalette(_))
    ) {
        app.mouse.picker_scroll_offset.set(0);
    }
    if !matches!(
        app.modal,
        Some(ActiveModal::Confirm(_) | ActiveModal::Output(_))
    ) {
        app.confirm_max_scroll.set(None);
    }
    let footer_height = compute_footer_height(app, frame.area());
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
        render_help_modal_with_cache(
            frame,
            app.help_scroll,
            &app.help_max_scroll,
            &mut app.mouse.layout.borrow_mut(),
            &app.theme,
            &app.keymap,
        );
    } else if app.show_error_inspector {
        render_error_inspector_modal_with_cache(frame, app, &mut app.mouse.layout.borrow_mut());
    } else if let Some(modal) = &app.modal {
        render_modal_with_cache(
            frame,
            modal,
            app.spinner_tick,
            &app.mouse.picker_scroll_offset,
            &app.confirm_max_scroll,
            &mut app.mouse.layout.borrow_mut(),
            &app.theme,
        );
    }
}

const MAX_ERROR_FOOTER_INNER_ROWS: u16 = 4;

fn build_error_footer_lines<'a>(app: &'a App, banner: &'a crate::app::Banner) -> Vec<Line<'a>> {
    let theme = &app.theme;
    let mut first_line = Vec::new();
    if app.is_loading() {
        first_line.push(Span::styled(
            "[Loading...] ",
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        ));
    }
    first_line.push(Span::styled(
        "ERROR: ",
        Style::default()
            .fg(theme.error)
            .add_modifier(Modifier::BOLD),
    ));
    first_line.push(Span::raw(sanitize_display(&banner.message)));
    let mut out = vec![Line::from(first_line)];
    if let Some(hint) = banner.hint.as_deref() {
        out.push(Line::from(vec![
            Span::styled("Hint: ", Style::default().fg(theme.warning)),
            Span::raw(sanitize_display(hint)),
        ]));
    }
    out
}

fn compute_footer_height(app: &App, area: Rect) -> u16 {
    if app.filter_editing || app.pane_search_editing() {
        return 3;
    }
    let Some(banner) = app.banner.as_ref().filter(|b| b.is_error) else {
        return 3;
    };
    let inner_width = area.width.saturating_sub(2).max(1);
    let lines = build_error_footer_lines(app, banner);
    let wrapped_rows = wrapped_lines_rows(&lines, inner_width);
    let desired_inner = u16::try_from(wrapped_rows)
        .unwrap_or(MAX_ERROR_FOOTER_INNER_ROWS)
        .clamp(1, MAX_ERROR_FOOTER_INNER_ROWS);
    let max_footer = area.height.saturating_sub(3 + 8).max(3);
    desired_inner.saturating_add(2).min(max_footer)
}

pub(crate) fn record_split_panes(app: &App, left: Rect, right: Option<Rect>) {
    let mut layout = app.mouse.layout.borrow_mut();
    layout.left_pane = Some(left);
    layout.right_pane = right;
}

pub(crate) fn split_horizontal(app: &App, area: Rect, left_pct: u16, right_pct: u16) -> [Rect; 2] {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(left_pct),
            Constraint::Percentage(right_pct),
        ])
        .split(area);
    record_split_panes(app, panes[0], Some(panes[1]));
    [panes[0], panes[1]]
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
            .bg(app.theme.highlight_bg)
            .fg(app.theme.highlight_fg)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_stateful_widget(list, area, &mut list_state);
    app.mouse.list_scroll_offsets[tab.index()].set(list_state.offset());
    if selected.is_some() {
        app.mouse.layout.borrow_mut().list_inner_area = Some(inner);
    }
}

pub(crate) fn pane_block<'a>(
    title: impl Into<Line<'a>>,
    focused: bool,
    theme: &Theme,
) -> Block<'a> {
    let border_style = if focused {
        Style::default()
            .fg(theme.border_focused)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.border_unfocused)
    };
    Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .title(title)
}

pub(crate) fn pane_max_scroll(content_len: usize, area: Rect) -> u16 {
    let viewport = usize::from(area.height.saturating_sub(2).max(1));
    u16::try_from(content_len.saturating_sub(viewport)).unwrap_or(u16::MAX)
}

pub(crate) fn clamp_scroll_offset(scroll: u16, content_len: usize, area: Rect) -> u16 {
    scroll.min(pane_max_scroll(content_len, area))
}

pub(crate) fn render_vertical_scrollbar(
    frame: &mut Frame<'_>,
    area: Rect,
    content_len: usize,
    scroll: u16,
    focused: bool,
    theme: &Theme,
) {
    if area.height < 3 {
        return;
    }
    let viewport = usize::from(area.height.saturating_sub(2).max(1));
    if content_len <= viewport {
        return;
    }
    let max_scroll = content_len.saturating_sub(viewport);
    let clamped = usize::from(scroll).min(max_scroll);
    let style = if focused {
        Style::default().fg(theme.border_focused)
    } else {
        Style::default().fg(theme.border_unfocused)
    };
    let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight).style(style);
    let mut state = ScrollbarState::new(max_scroll.saturating_add(1))
        .position(clamped)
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_detail_paragraph<'a>(
    frame: &mut Frame<'_>,
    app: &App,
    pane: PaneFocus,
    area: Rect,
    title: impl Into<Line<'a>>,
    lines: Vec<Line<'a>>,
    scroll: u16,
    search: Option<&PaneSearchState>,
) {
    let focused = app.focused_pane == pane;
    let theme = &app.theme;
    let lines = highlight_lines_for_search(lines, search, theme);
    let title = append_search_title(title, search, theme);
    let inner_width = area.width.saturating_sub(2).max(1);
    let content_len = wrapped_lines_rows(&lines, inner_width);
    let max_scroll = pane_max_scroll(content_len, area);
    app.set_cached_pane_max_scroll(pane, max_scroll);
    let clamped = clamp_scroll_offset(scroll, content_len, area);
    let widget = Paragraph::new(lines)
        .block(pane_block(title, focused, theme))
        .wrap(Wrap { trim: false })
        .scroll((clamped, 0));
    frame.render_widget(widget, area);
    render_vertical_scrollbar(frame, area, content_len, clamped, focused, theme);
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
                .fg(app.theme.graph)
                .add_modifier(Modifier::BOLD),
        ));
    } else if app.is_loading() {
        header_spans.push(Span::styled(
            "[Loading...] ",
            Style::default()
                .fg(app.theme.warning)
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
        .style(Style::default().fg(app.theme.tab_inactive_fg))
        .highlight_style(
            Style::default()
                .fg(app.theme.tab_active_fg)
                .bg(app.theme.tab_active_bg)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );
    if tight_padding {
        tabs = tabs.padding("", "").divider("|");
    }
    frame.render_widget(tabs, area);
}

fn render_footer(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = &app.theme;
    if app.filter_editing {
        let query = sanitize_display(app.active_filter());
        let text = Line::from(vec![
            Span::styled(
                "FILTER: ",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("/{query}_")),
            Span::styled(
                "  (Enter: keep | Esc: clear | Ctrl+c: quit)",
                Style::default().fg(theme.muted),
            ),
        ]);
        let footer = Paragraph::new(text).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border_focused)),
        );
        frame.render_widget(footer, area);
        return;
    }

    if app.pane_search_editing() {
        let search = app.active_pane_search();
        let query = sanitize_display(&search.query);
        let counter = search.counter_label();
        let hint = if counter.is_empty() {
            "  (Enter: keep | Esc: clear | Ctrl+c: quit)".to_owned()
        } else {
            format!(" {counter}  (Enter: keep | n/N: next/prev | Esc: clear)")
        };
        let text = Line::from(vec![
            Span::styled(
                "SEARCH: ",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("/{query}_")),
            Span::styled(hint, Style::default().fg(theme.muted)),
        ]);
        let footer = Paragraph::new(text).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border_focused)),
        );
        frame.render_widget(footer, area);
        return;
    }

    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.border_unfocused));
    let mut prefix_spans = Vec::new();
    if app.is_loading() {
        prefix_spans.push(Span::styled(
            "[Loading...] ",
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let mut wrap_footer = false;
    let lines: Vec<Line<'_>> = match &app.banner {
        Some(banner) if banner.is_error => {
            wrap_footer = true;
            let extra_errors = app.total_error_count().saturating_sub(1);
            let title = if extra_errors > 0 {
                format!(" +{extra_errors} more | E: Errors ")
            } else {
                " E: Errors ".to_owned()
            };
            block = block
                .border_style(Style::default().fg(theme.error))
                .title(title);
            build_error_footer_lines(app, banner)
        }
        Some(banner) => {
            if !app.error_history.is_empty() {
                block = block.title(format!(" E: Errors ({}) ", app.error_history.len()));
            }
            let mut first_line = prefix_spans;
            first_line.push(Span::styled("INFO: ", Style::default().fg(theme.success)));
            first_line.push(Span::raw(sanitize_display(&banner.message)));
            vec![Line::from(first_line)]
        }
        None => {
            if !app.error_history.is_empty() {
                block = block.title(format!(
                    " {}: Errors ({}) ",
                    sanitize_display(&app.keymap.label(crate::keymap::Action::ErrorInspector)),
                    app.error_history.len()
                ));
            }
            let inner_width = area.width.saturating_sub(2);
            let hints = footer_hints(
                &app.keymap,
                app.active_tab,
                app.focused_pane,
                app.has_active_pane_search(),
                inner_width,
            );
            let mut first_line = prefix_spans;
            first_line.push(Span::raw(sanitize_display(&hints).into_owned()));
            vec![Line::from(first_line)]
        }
    };

    let mut footer = Paragraph::new(lines).block(block);
    if wrap_footer {
        footer = footer.wrap(Wrap { trim: false });
    }
    frame.render_widget(footer, area);
}

fn footer_hints(
    keymap: &crate::keymap::Keymap,
    tab: Tab,
    focused_pane: PaneFocus,
    has_active_search: bool,
    inner_width: u16,
) -> String {
    use crate::keymap::Action;

    let k = |action: Action| keymap.label(action);
    let primary_key = |action: Action| {
        keymap
            .bindings_for(action)
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| keymap.label(action))
    };

    let help = k(Action::Help);
    let quit = k(Action::Quit);
    let palette = primary_key(Action::CommandPalette);
    let refresh = k(Action::Refresh);
    let prev_tab = primary_key(Action::PrevTab);
    let next_tab = primary_key(Action::NextTab);
    let pane = primary_key(Action::TogglePane);
    let filter = primary_key(Action::Filter);
    let search = primary_key(Action::PaneSearch);

    if tab.is_split() && focused_pane == PaneFocus::Right {
        let next = primary_key(Action::SearchNext);
        let prev = primary_key(Action::SearchPrev);
        let esc = primary_key(Action::CancelOrClear);
        if has_active_search {
            let wide = format!(
                "{search}: Search | {next}/{prev}: Next/Prev match | {esc}: Clear search | {filter}: List filter | {pane}: Switch pane | {help}: Help"
            );
            return if usize::from(inner_width) >= wide.len() {
                wide
            } else {
                format!(
                    "{search}:Search {next}/{prev}:Match {esc}:Clr | {filter}:Filter {pane}:Pane | {help}:Help"
                )
            };
        }
        let down = primary_key(Action::MoveDown);
        let up = primary_key(Action::MoveUp);
        let wide = format!(
            "{search}: Search pane | {filter}: List filter | {pane}: Switch pane | {down}/{up}: Scroll | {palette}: Palette | {help}: Help | {quit}: Quit"
        );
        return if usize::from(inner_width) >= wide.len() {
            wide
        } else {
            format!(
                "{search}:Search {filter}:Filter {pane}:Pane | {down}/{up}:Scroll | {help}:Help | {quit}:Quit"
            )
        };
    }

    let tabs_wide = format!("1-9,0,-/{prev_tab}/{next_tab}: Tabs");
    let git_cluster = format!(
        "{}/{}/{}/{}/{}",
        primary_key(Action::RemoteFetch),
        primary_key(Action::RemotePull),
        primary_key(Action::RemotePush),
        primary_key(Action::GitSync),
        primary_key(Action::GitMenu),
    );

    let (wide, narrow) = match tab {
        Tab::Diff => {
            let prev_blk = primary_key(Action::PrevBlock);
            let next_blk = primary_key(Action::NextBlock);
            let toggle = primary_key(Action::ToggleHunk);
            let clear = primary_key(Action::ClearHunks);
            let restore = primary_key(Action::Restore);
            let split = primary_key(Action::Split);
            let squash = primary_key(Action::Squash);
            (
                format!(
                    "{tabs_wide} | {prev_blk}/{next_blk}: Hunk | {toggle}: Toggle | {clear}: Clear | {restore}: Restore {split}: Split {squash}: Squash | {palette}: Cmd | {help}: Help"
                ),
                format!(
                    "{prev_blk}/{next_blk}:Hunk {toggle}:Sel {clear}:Clr | {restore}:Rest {split}:Split {squash}:Sq | {help}:Help | {quit}:Quit"
                ),
            )
        }
        Tab::PullRequests => {
            let chk = primary_key(Action::PrCheck);
            let sync = primary_key(Action::PrSync);
            let out = primary_key(Action::PrCheckout);
            let new = primary_key(Action::PrCreate);
            let rdy = primary_key(Action::PrReady);
            (
                format!(
                    "{tabs_wide} | PR: {chk}:Check {sync}:Sync {out}:Checkout {new}:Create {rdy}:Ready | {palette}: Cmd | {refresh}: Forge | {help}: Help | {quit}: Quit"
                ),
                format!(
                    "1-9,0,-:Tabs | PR {chk}:Chk {sync}:Sync {out}:Out {new}:New {rdy}:Rdy | {refresh}:Forge | {help}:Help | {quit}:Quit"
                ),
            )
        }
        Tab::Status => {
            let ops = format!(
                "{}/{}/{}/{}/{}",
                primary_key(Action::Stash),
                primary_key(Action::Merge),
                primary_key(Action::Split),
                primary_key(Action::Revert),
                primary_key(Action::Clean),
            );
            (
                format!(
                    "{tabs_wide} | {palette}: Cmd | {git_cluster}: Remote/Git | {ops}: Ops | {refresh}: Refresh | {help}: Help | {quit}: Quit"
                ),
                format!(
                    "{palette}:Cmd | {git_cluster}:Git | {ops}:Ops | {refresh}:Ref | {help}:Help | {quit}:Quit"
                ),
            )
        }
        Tab::Log => {
            let ops = format!(
                "{}/{}/{}/{}",
                primary_key(Action::Stash),
                primary_key(Action::Merge),
                primary_key(Action::Split),
                primary_key(Action::Revert),
            );
            (
                format!(
                    "{tabs_wide} | {palette}: Cmd | {git_cluster}: Remote/Git | {ops}: Ops | {refresh}: Refresh | {help}: Help | {quit}: Quit"
                ),
                format!(
                    "{palette}:Cmd | {git_cluster}:Git | {ops}:Ops | {refresh}:Ref | {help}:Help | {quit}:Quit"
                ),
            )
        }
        Tab::Conflicts => {
            let hunk = primary_key(Action::ConflictResolveHunk);
            let take = primary_key(Action::ConflictTakeFile);
            let mark = primary_key(Action::ConflictMarkResolved);
            (
                format!(
                    "{tabs_wide} | {hunk}: Hunk | {take}: Take | {mark}: Resolved | {palette}: Cmd | {refresh}: Refresh | {help}: Help | {quit}: Quit"
                ),
                format!(
                    "{palette}:Cmd | {hunk}:Hunk {take}:Take {mark}:Done | {help}:Help | {quit}:Quit"
                ),
            )
        }
        Tab::Workspaces => {
            let watch = primary_key(Action::WatchToggle);
            let add = primary_key(Action::WorkspaceAdd);
            let prune = primary_key(Action::WorkspacePrune);
            (
                format!(
                    "{tabs_wide} | {watch}: Watch | {add}: Add | {prune}: Prune | {palette}: Cmd | {refresh}: Refresh | {help}: Help | {quit}: Quit"
                ),
                format!(
                    "{palette}:Cmd | {watch}:Watch {add}:Add {prune}:Prune | {help}:Help | {quit}:Quit"
                ),
            )
        }
        Tab::Agents => {
            let diff = primary_key(Action::AgentDiff);
            let cp = primary_key(Action::AgentCheckpoint);
            let prom = primary_key(Action::AgentPromote);
            (
                format!(
                    "{tabs_wide} | {diff}: Diff | {cp}: Checkpoint | {prom}: Promote | {palette}: Cmd | {refresh}: Refresh | {help}: Help | {quit}: Quit"
                ),
                format!(
                    "{palette}:Cmd | {diff}:Diff {cp}:Ckpt {prom}:Prom | {help}:Help | {quit}:Quit"
                ),
            )
        }
        Tab::Oplog => {
            let restore = primary_key(Action::OpRestore);
            (
                format!(
                    "{tabs_wide} | {restore}: Restore Op | {palette}: Cmd | {refresh}: Refresh | {help}: Help | {quit}: Quit"
                ),
                format!("{palette}:Cmd | {restore}:Restore | {refresh}:Ref | {help}:Help | {quit}:Quit"),
            )
        }
        _ => (
            format!(
                "{tabs_wide} | {palette}: Cmd | {git_cluster}: Remote/Git | {refresh}: Refresh | {help}: Help | {quit}: Quit"
            ),
            format!("{palette}:Cmd | {git_cluster}:Git | {refresh}:Ref | {help}:Help | {quit}:Quit"),
        ),
    };

    if usize::from(inner_width) >= wide.len() {
        wide
    } else {
        narrow
    }
}
