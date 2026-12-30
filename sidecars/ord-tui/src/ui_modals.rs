//! Ratatui modal overlay renderers for `ord-tui` (prompts, pickers, confirmations, help).

use std::cell::Cell;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::app_mouse::LayoutCache;
use crate::modal::{ActiveModal, ConfirmModal, LoadingModal, PickerModal, TextPromptModal};
use crate::sanitize::sanitize_display;

const SPINNER_FRAMES: [&str; 4] = ["|", "/", "-", "\\"];

/// Renders the currently active modal overlay centered over the terminal area.
pub fn render_modal(frame: &mut Frame<'_>, modal: &ActiveModal, spinner_tick: u64) {
    let picker_offset = Cell::new(0);
    let mut cache = LayoutCache::default();
    render_modal_with_cache(frame, modal, spinner_tick, &picker_offset, &mut cache);
}

pub(crate) fn render_modal_with_cache(
    frame: &mut Frame<'_>,
    modal: &ActiveModal,
    spinner_tick: u64,
    picker_offset: &Cell<usize>,
    cache: &mut LayoutCache,
) {
    match modal {
        ActiveModal::Loading(loading) => render_loading_modal(frame, loading, spinner_tick, cache),
        ActiveModal::TextPrompt(prompt) => render_text_prompt_modal(frame, prompt, cache),
        ActiveModal::Picker(picker) => render_picker_modal(frame, picker, picker_offset, cache),
        ActiveModal::Confirm(confirm) => render_confirm_modal(frame, confirm, cache),
    }
}

fn render_loading_modal(
    frame: &mut Frame<'_>,
    modal: &LoadingModal,
    spinner_tick: u64,
    cache: &mut LayoutCache,
) {
    let area = centered_rect(64, 28, frame.area());
    cache.modal_area = Some(area);
    frame.render_widget(Clear, area);

    let spinner = SPINNER_FRAMES[(spinner_tick as usize) % SPINNER_FRAMES.len()];
    let hint = if modal.cancel_slot.is_some() {
        "Esc: Cancel | Ctrl+c: Quit"
    } else {
        "Write in progress (cannot cancel with Esc) | Ctrl+c: Quit"
    };

    let lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(
                format!(" {spinner} "),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(sanitize_display(&modal.message)),
        ]),
        Line::from(""),
        Line::from(Span::styled(hint, Style::default().fg(Color::DarkGray))),
    ];

    let widget = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .title(sanitize_display(&modal.title).into_owned()),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

fn render_text_prompt_modal(
    frame: &mut Frame<'_>,
    modal: &TextPromptModal,
    cache: &mut LayoutCache,
) {
    let area = if modal.multiline {
        centered_rect(72, 55, frame.area())
    } else {
        centered_rect(70, 35, frame.area())
    };
    cache.modal_area = Some(area);
    frame.render_widget(Clear, area);

    let (cursor_line, cursor_col) = modal.cursor_line_col();
    let mut lines = vec![
        Line::from(Span::styled(
            sanitize_display(&modal.prompt),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];

    // Split on '\n' BEFORE calling sanitize_display on each line so internal
    // newlines render as real line breaks while unsafe controls stay escaped.
    for (line_idx, raw_line) in modal.input.split('\n').enumerate() {
        let prefix = if line_idx == 0 {
            Span::styled("> ", Style::default().fg(Color::Cyan))
        } else {
            Span::styled("  ", Style::default().fg(Color::DarkGray))
        };

        let mut spans = vec![prefix];
        if line_idx == cursor_line {
            let line_char_len = raw_line.chars().count();
            let clamped_col = cursor_col.min(line_char_len);
            let before_end = raw_line
                .char_indices()
                .nth(clamped_col)
                .map(|(i, _)| i)
                .unwrap_or(raw_line.len());
            let before = &raw_line[..before_end];
            if !before.is_empty() {
                spans.push(Span::raw(sanitize_display(before)));
            }
            if clamped_col < line_char_len {
                let after_cursor_start = raw_line
                    .char_indices()
                    .nth(clamped_col + 1)
                    .map(|(i, _)| i)
                    .unwrap_or(raw_line.len());
                let cur_slice = &raw_line[before_end..after_cursor_start];
                let after = &raw_line[after_cursor_start..];
                spans.push(Span::styled(
                    sanitize_display(cur_slice),
                    Style::default().bg(Color::Cyan).fg(Color::Black),
                ));
                if !after.is_empty() {
                    spans.push(Span::raw(sanitize_display(after)));
                }
            } else {
                spans.push(Span::styled("_", Style::default().fg(Color::Cyan)));
            }
        } else {
            spans.push(Span::raw(sanitize_display(raw_line)));
        }
        lines.push(Line::from(spans));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        sanitize_display(&modal.hint),
        Style::default().fg(Color::DarkGray),
    )));

    let widget = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(sanitize_display(&modal.title).into_owned()),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

fn render_picker_modal(
    frame: &mut Frame<'_>,
    modal: &PickerModal,
    picker_offset: &Cell<usize>,
    cache: &mut LayoutCache,
) {
    let area = centered_rect(70, 55, frame.area());
    cache.modal_area = Some(area);
    frame.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(sanitize_display(&modal.title).into_owned());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(inner);

    let subtitle = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&modal.subtitle),
        Style::default().fg(Color::Yellow),
    )))
    .wrap(Wrap { trim: false });
    frame.render_widget(subtitle, sections[0]);

    let items: Vec<ListItem<'_>> = modal
        .items
        .iter()
        .map(|item| {
            let mut spans = vec![Span::raw(sanitize_display(&item.label))];
            if !item.detail.is_empty() {
                spans.push(Span::styled(
                    format!("  {}", sanitize_display(&item.detail)),
                    Style::default().fg(Color::DarkGray),
                ));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();

    let mut list_state = ListState::default().with_offset(picker_offset.get());
    if !modal.items.is_empty() {
        list_state.select(Some(modal.selected));
    }
    let list = List::new(items).highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_stateful_widget(list, sections[1], &mut list_state);
    picker_offset.set(list_state.offset());
    cache.picker_list_area = Some(sections[1]);

    let footer = Paragraph::new(Line::from(Span::styled(
        "j/k/Up/Down/Wheel: Select | Enter/Double-click: Choose | Esc: Cancel",
        Style::default().fg(Color::Cyan),
    )));
    frame.render_widget(footer, sections[2]);
}

fn render_confirm_modal(frame: &mut Frame<'_>, modal: &ConfirmModal, cache: &mut LayoutCache) {
    let area = centered_rect(72, 62, frame.area());
    cache.modal_area = Some(area);
    frame.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(sanitize_display(&modal.title).into_owned());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(inner);

    let header = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&modal.header),
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    )))
    .wrap(Wrap { trim: false });
    frame.render_widget(header, sections[0]);

    let body_lines: Vec<Line<'_>> = modal
        .lines
        .iter()
        .map(|line| Line::from(sanitize_display(line)))
        .collect();
    let body = Paragraph::new(body_lines)
        .scroll((modal.scroll, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(body, sections[1]);

    let footer = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&modal.confirm_prompt),
        Style::default().fg(Color::Cyan),
    )));
    frame.render_widget(footer, sections[2]);
}

/// Renders the global keybinding help overlay.
pub fn render_help_modal(frame: &mut Frame<'_>) {
    let mut cache = LayoutCache::default();
    render_help_modal_with_cache(frame, &mut cache);
}

pub(crate) fn render_help_modal_with_cache(frame: &mut Frame<'_>, cache: &mut LayoutCache) {
    let area = centered_rect(84, 94, frame.area());
    cache.modal_area = Some(area);
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("Ordinality TUI Keybindings & Mouse Controls (all reads & mutations via `ord --json`)"),
        Line::from("  1..9, 0, - / [ / ]     : Switch tabs (9:PRs opt-in forge, 0:Workspaces, -:Oplog)"),
        Line::from("  w / a / c (Workspaces) : Toggle live watch / All vs Selected / Clear stream"),
        Line::from("  Tab / Shift+Tab        : Toggle focus between left and right panes"),
        Line::from("  j / k / Up / Down      : Move selection or scroll focused detail pane"),
        Line::from("  g / G                  : Jump to top / bottom of focused pane"),
        Line::from("  Ctrl+d / Ctrl+u        : Scroll half-page down / up (PgUp/PgDn: 10 lines)"),
        Line::from("  { / }                  : Jump prev / next hunk (Diff) or conflict block (Conflicts)"),
        Line::from("  h/l / Left/Right/Home  : Pan horizontally / reset col 0 (Diff & Blame, wrap off)"),
        Line::from("  W (on Diff / Blame)    : Toggle code line wrapping"),
        Line::from("  / / f                  : Filter active list (Log `/`: revset `ord log -r`)"),
        Line::from("  Enter / b / e          : Diff/PR detail/Oplog restore | Blame | Evolog"),
        Line::from(
            "  s / d / c / n / D / x  : Save (`ord save --non-interactive`) / Describe / Branch / Restore",
        ),
        Line::from("  S / R / A (on Log)     : Dry-run Squash / Rebase / Abandon revision"),
        Line::from("  t / m (on Conflicts)   : Resolve `--take <side>` / `--mark-resolved`"),
        Line::from(
            "  R (on Oplog)           : Dry-run restore selected operation (`ord op restore`)",
        ),
        Line::from("  u / U                  : Dry-run Undo (or Agent run undo) / Redo"),
        Line::from(
            "  F / p / P / Y          : Remote Fetch / Pull / Push / Git Sync (Esc or Ctrl+x cancels)",
        ),
        Line::from(
            "  y (non-PR tabs)        : Git Sync & Remote menu (same workflows; Esc/Ctrl+x cancels)",
        ),
        Line::from(
            "  z/M/L/v (Status/Log), X: Stash | Dry-run Merge / Split / Revert / Clean (Status)",
        ),
        Line::from(
            "  K/y/o/N/M (on 9:PRs)   : Offline Check / Stack Sync / Checkout / Create / Ready",
        ),
        Line::from(
            "  Mouse Wheel / Click    : Scroll hovered pane or modal | Click tabs/panes/rows (2x: open)",
        ),
        Line::from(
            "  Alt+m / F2 / --no-mouse: Toggle mouse capture for native terminal text selection",
        ),
        Line::from(
            "  r / ? / Esc / Ctrl+x   : Refresh (forge on 9:PRs) / Help / Cancel remote / Clear",
        ),
        Line::from("  q / Ctrl+c             : Quit (Ctrl+c exits from all modes & modals)"),
    ];
    let help = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Help "))
        .wrap(Wrap { trim: false });
    frame.render_widget(help, area);
}

pub(crate) fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}
