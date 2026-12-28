//! Ratatui rendering for inline write modals (`TextInput`, `Picker`, `ConfirmPreview`).

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::modal::{ConfirmPreviewModal, PickerModal, TextInputModal, WriteModal};
use crate::sanitize::sanitize_display;

/// Renders the currently active [`WriteModal`] centered over the screen.
pub fn render_write_modal(frame: &mut Frame<'_>, modal: &WriteModal) {
    match modal {
        WriteModal::TextInput(m) => render_text_input_modal(frame, m),
        WriteModal::Picker(m) => render_picker_modal(frame, m),
        WriteModal::ConfirmPreview(m) => render_confirm_preview_modal(frame, m),
    }
}

fn render_text_input_modal(frame: &mut Frame<'_>, modal: &TextInputModal) {
    let area = centered_rect(68, 36, frame.area());
    frame.render_widget(Clear, area);

    let lines = vec![
        Line::from(Span::styled(
            sanitize_display(&modal.prompt),
            Style::default().fg(Color::Yellow),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "> ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(sanitize_display(&modal.input)),
            Span::styled("_", Style::default().fg(Color::Cyan)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Press [Enter] to submit, [Backspace] to edit, or [Esc] to cancel.",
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
    let area = centered_rect(72, 60, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(sanitize_display(&modal.title).into_owned());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(inner);

    let prompt = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&modal.prompt),
        Style::default().fg(Color::Yellow),
    )))
    .wrap(Wrap { trim: false });
    frame.render_widget(prompt, chunks[0]);

    let items: Vec<ListItem<'_>> = modal
        .items
        .iter()
        .map(|item| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    sanitize_display(&item.label),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::styled(
                    sanitize_display(&item.detail),
                    Style::default().fg(Color::DarkGray),
                ),
            ]))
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
    frame.render_stateful_widget(list, chunks[1], &mut list_state);

    let hint = Paragraph::new(Line::from(Span::styled(
        "j/k or Up/Down: Move | Enter: Select | Esc: Cancel",
        Style::default().fg(Color::DarkGray),
    )));
    frame.render_widget(hint, chunks[2]);
}

fn render_confirm_preview_modal(frame: &mut Frame<'_>, modal: &ConfirmPreviewModal) {
    let area = centered_rect(72, 60, frame.area());
    frame.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(Span::styled(
            sanitize_display(&modal.command_summary),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    for line in &modal.preview_lines {
        lines.push(Line::from(sanitize_display(line)));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Press [y] to confirm and execute, or [n]/[Esc] to cancel.",
        Style::default().fg(Color::Cyan),
    )));

    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(sanitize_display(&modal.title).into_owned()),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, area);
}

/// Renders the dry-run confirmation modal for `ord undo --run`.
pub fn render_undo_modal(frame: &mut Frame<'_>, modal: &crate::app::UndoPreviewModal) {
    let area = centered_rect(70, 60, frame.area());
    frame.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                "Dry-Run Preview: ord undo --run {}",
                sanitize_display(&modal.run_id)
            ),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    if modal.plan.noop || modal.plan.plans.is_empty() {
        lines.push(Line::from("Nothing to undo for this run."));
    } else {
        lines.push(Line::from("Planned file actions:"));
        for p in &modal.plan.plans {
            lines.push(Line::from(format!(
                "  - [{}] {}",
                sanitize_display(&p.action),
                sanitize_display(&p.path)
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Press [y] to execute `ord undo --run --yes --json`, or [n]/[Esc] to cancel.",
        Style::default().fg(Color::Cyan),
    )));

    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm Selective Agent Run Undo "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, area);
}

/// Renders the `?` keybinding help overlay.
pub fn render_help_modal(frame: &mut Frame<'_>) {
    let area = centered_rect(74, 78, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("Ordinality TUI Keybindings (all data and writes via `ord --json`)"),
        Line::from(""),
        Line::from("Navigation & Inspection:"),
        Line::from("  1..8 / Tab / Shift+Tab : Switch pane"),
        Line::from("  j / k / Up / Down      : Move selection"),
        Line::from("  PgUp / PgDn            : Scroll diff / blame / waves"),
        Line::from("  Enter                  : Open diff for selected file or revision"),
        Line::from("  b (Status) / e (Log)   : Open Blame / Evolution Log"),
        Line::from("  r                      : Refresh active view"),
        Line::from(""),
        Line::from("Write Actions (Status & Log):"),
        Line::from("  s (Status/Log)         : Save working copy (`ord save -m`)"),
        Line::from("  d (Status/Log)         : Describe revision (`ord describe -m`)"),
        Line::from("  B / D (Status/Log)     : Create / Delete branch (`ord branch`)"),
        Line::from("  w (Status/Log)         : Switch branch (dry-run preview if dirty)"),
        Line::from("  x (Status)             : Dry-run preview & restore selected file"),
        Line::from("  S (Log)                : Dry-run preview & squash selected revision"),
        Line::from("  R (Log)                : Dry-run preview & rebase selected revision"),
        Line::from("  A (Log)                : Dry-run preview & abandon selected revision"),
        Line::from("  u (Agents)             : Dry-run preview of `ord undo --run`"),
        Line::from(""),
        Line::from("  ? / Esc / q / Ctrl+C   : Toggle help / Cancel modal / Quit"),
    ];
    let help = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Help "))
        .wrap(Wrap { trim: false });
    frame.render_widget(help, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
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
