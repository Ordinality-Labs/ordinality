//! Ratatui modal overlay renderers for `ord-tui` (prompts, pickers, confirmations, help).

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::modal::{ActiveModal, ConfirmModal, PickerModal, TextPromptModal};
use crate::sanitize::sanitize_display;

/// Renders the currently active modal overlay centered over the terminal area.
pub fn render_modal(frame: &mut Frame<'_>, modal: &ActiveModal) {
    match modal {
        ActiveModal::TextPrompt(prompt) => render_text_prompt_modal(frame, prompt),
        ActiveModal::Picker(picker) => render_picker_modal(frame, picker),
        ActiveModal::Confirm(confirm) => render_confirm_modal(frame, confirm),
    }
}

fn render_text_prompt_modal(frame: &mut Frame<'_>, modal: &TextPromptModal) {
    let area = centered_rect(70, 35, frame.area());
    frame.render_widget(Clear, area);

    let lines = vec![
        Line::from(Span::styled(
            sanitize_display(&modal.prompt),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("> ", Style::default().fg(Color::Cyan)),
            Span::raw(sanitize_display(&modal.input)),
            Span::styled("_", Style::default().fg(Color::Cyan)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            sanitize_display(&modal.hint),
            Style::default().fg(Color::DarkGray),
        )),
    ];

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
    let area = centered_rect(84, 92, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("Ordinality TUI Keybindings (all reads & mutations via `ord --json`)"),
        Line::from("  1..9 / [ / ]           : Switch tabs (9:OpLog, lazy-loaded)"),
        Line::from("  Tab / Shift+Tab        : Toggle pane focus (j/k: move, g/G: top/bottom)"),
        Line::from("  Ctrl+d / Ctrl+u        : Half-page scroll (PgUp/PgDn: 10 lines)"),
        Line::from("  / / f                  : Filter active list (Log: revset `ord log -r`)"),
        Line::from("  Enter / b / e          : Diff (or OpLog restore) / Blame / Evolog"),
        Line::from("  y / Ctrl+x             : Git Sync menu (worker) / Cancel Git remote"),
        Line::from("  z (Status / Log)       : Stash menu (`push`, `pop`, `apply`, `drop`)"),
        Line::from("  M / P / v / X          : Dry-run Merge / Split / Revert / Clean"),
        Line::from("  s / d / c / n / D / x  : Save (`ord save --non-interactive`) / Describe / Branch / Restore"),
        Line::from("  S / R / A (Log/OpLog)  : Squash / Rebase (or OpLog restore) / Abandon"),
        Line::from("  t / m (Conflicts)      : Resolve `--take <side>` / `--mark-resolved`"),
        Line::from("  u / U                  : Dry-run `ord undo` (`--run` on Agents) / `redo`"),
        Line::from("  r / ? / Esc            : Refresh / Toggle help / Cancel / Clear filter"),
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
