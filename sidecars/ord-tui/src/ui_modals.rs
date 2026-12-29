//! Ratatui modal overlay renderers for `ord-tui` (prompts, pickers, confirmations, help).

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::modal::{ActiveModal, ConfirmModal, LoadingModal, PickerModal, TextPromptModal};
use crate::sanitize::sanitize_display;

const SPINNER_FRAMES: [&str; 4] = ["|", "/", "-", "\\"];

/// Renders the currently active modal overlay centered over the terminal area.
pub fn render_modal(frame: &mut Frame<'_>, modal: &ActiveModal, spinner_tick: u64) {
    match modal {
        ActiveModal::Loading(loading) => render_loading_modal(frame, loading, spinner_tick),
        ActiveModal::TextPrompt(prompt) => render_text_prompt_modal(frame, prompt),
        ActiveModal::Picker(picker) => render_picker_modal(frame, picker),
        ActiveModal::Confirm(confirm) => render_confirm_modal(frame, confirm),
    }
}

fn render_loading_modal(frame: &mut Frame<'_>, modal: &LoadingModal, spinner_tick: u64) {
    let area = centered_rect(64, 28, frame.area());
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

fn render_text_prompt_modal(frame: &mut Frame<'_>, modal: &TextPromptModal) {
    let area = if modal.multiline {
        centered_rect(72, 55, frame.area())
    } else {
        centered_rect(70, 35, frame.area())
    };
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

fn render_picker_modal(frame: &mut Frame<'_>, modal: &PickerModal) {
    let area = centered_rect(70, 55, frame.area());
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

    let mut list_state = ListState::default();
    if !modal.items.is_empty() {
        list_state.select(Some(modal.selected));
    }
    let list = List::new(items).highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_stateful_widget(list, sections[1], &mut list_state);

    let footer = Paragraph::new(Line::from(Span::styled(
        "j/k/Up/Down: Select | Enter: Choose | Esc: Cancel",
        Style::default().fg(Color::Cyan),
    )));
    frame.render_widget(footer, sections[2]);
}

fn render_confirm_modal(frame: &mut Frame<'_>, modal: &ConfirmModal) {
    let area = centered_rect(72, 62, frame.area());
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
    let area = centered_rect(84, 94, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("Ordinality TUI Keybindings (all reads & mutations via `ord --json`)"),
        Line::from("  1..9, 0, - / [ / ]     : Switch tabs (9:PRs is opt-in offline by default)"),
        Line::from("  w / a / c (Workspaces) : Toggle live watch / All vs Selected / Clear stream"),
        Line::from("  Tab / Shift+Tab        : Toggle focus between left and right panes"),
        Line::from("  j / k / Up / Down      : Move selection or scroll focused detail pane"),
        Line::from("  g / G                  : Jump to top / bottom of focused pane"),
        Line::from("  Ctrl+d / Ctrl+u        : Scroll half-page down / up"),
        Line::from("  PgUp / PgDn            : Scroll detail pane by 10 lines"),
        Line::from("  / (non-Log) / f        : Filter active list (Enter: keep, Esc: clear)"),
        Line::from("  / (on Log)             : Filter log by revset (`ord log -r`, empty clears)"),
        Line::from("  Enter                  : Open diff (Status/Log), PR details (PRs), or restore (Oplog)"),
        Line::from("  b (on Status)          : Open Blame for selected file"),
        Line::from("  e (on Log)             : Open Evolution Log for selected revision"),
        Line::from("  s (on Status / Log)    : Save working copy (`ord save --non-interactive`)"),
        Line::from("  d (on Status / Log)    : Describe `@` or selected revision"),
        Line::from("  c / n / D (Status/Log) : Switch / Create / Delete branch"),
        Line::from("  x (on Status)          : Dry-run restore selected file (`ord restore`)"),
        Line::from("  S / R / A (on Log)     : Dry-run Squash / Rebase / Abandon revision"),
        Line::from("  t / m (on Conflicts)   : Resolve `--take <side>` / `--mark-resolved`"),
        Line::from(
            "  R (on Oplog)           : Dry-run restore selected operation (`ord op restore`)",
        ),
        Line::from("  u / U                  : Dry-run Undo (or Agent run undo) / Redo"),
        Line::from("  F / p / P / Y          : Remote Fetch / Pull / Push / Git Sync"),
        Line::from(
            "  K/y/o/N/M (on 9:PRs)   : Offline Check / Stack Sync / Checkout / Create / Ready",
        ),
        Line::from("  r                      : Refresh active tab (fetches forge on 9:PRs)"),
        Line::from(
            "  ? / Esc                : Toggle help / Cancel remote or modal / Clear filter",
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
