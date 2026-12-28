//! Ratatui rendering shell (header, footer, modals, and layout) for `ord-tui`.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Tabs, Wrap};
use ratatui::Frame;

use crate::app::{App, Tab, UndoPreviewModal};
use crate::sanitize::sanitize_display;
use crate::ui_views;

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
        Tab::Conflicts => ui_views::render_conflicts(frame, app, chunks[1]),
        Tab::Agents => ui_views::render_agents(frame, app, chunks[1]),
        Tab::ProofAndWaves => ui_views::render_proof_and_waves(frame, app, chunks[1]),
    }
    render_footer(frame, app, chunks[2]);

    if app.show_help {
        render_help_modal(frame);
    } else if let Some(modal) = &app.undo_modal {
        render_undo_modal(frame, modal);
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

pub(crate) fn format_list_title(base: &str, filter: &str, shown: usize, total: usize) -> String {
    if filter.is_empty() {
        format!(" {base} ")
    } else {
        format!(" {base} [/{} ({shown}/{total})] ", sanitize_display(filter))
    }
}

fn render_tabs(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let use_compact = area.width < 92;
    let tight_padding = area.width < 77;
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
    if app.is_loading() {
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
        tabs = tabs.padding("", "");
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
                "1-8/[/]: Tabs | Tab: Focus | /: Filter | j/k/g/G/Ctrl+d/u: Nav | r: Refresh | ?: Help | q/Ctrl+c: Quit",
            ));
            vec![Line::from(first_line)]
        }
    };

    let footer = Paragraph::new(lines).block(block);
    frame.render_widget(footer, area);
}

fn render_undo_modal(frame: &mut Frame<'_>, modal: &UndoPreviewModal) {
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
        "Press [y] to execute `ord undo --run --yes --json`, [n]/[Esc] to cancel, or [Ctrl+c] to quit.",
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

fn render_help_modal(frame: &mut Frame<'_>) {
    let area = centered_rect(72, 74, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("Ordinality TUI Keybindings (all data via `ord --json`)"),
        Line::from(""),
        Line::from("  1..8 / [ / ]           : Switch tabs (lazy-loaded on first visit)"),
        Line::from("  Tab / Shift+Tab        : Toggle focus between left and right panes"),
        Line::from("  j / k / Up / Down      : Move selection or scroll focused detail pane"),
        Line::from("  g / G                  : Jump to top / bottom of focused pane"),
        Line::from("  Ctrl+d / Ctrl+u        : Scroll half-page down / up"),
        Line::from("  PgUp / PgDn            : Scroll detail pane by 10 lines"),
        Line::from("  /                      : Filter active list (Enter: keep, Esc: clear)"),
        Line::from("  Enter                  : Open diff for selected file or revision"),
        Line::from("  b (on Status)          : Open Blame for selected file"),
        Line::from("  e (on Log)             : Open Evolution Log for selected revision"),
        Line::from("  u (on Agents)          : Dry-run preview of `ord undo --run`"),
        Line::from("  r                      : Refresh active tab (marks other tabs dirty)"),
        Line::from("  ? / Esc                : Toggle help / Close modal / Clear filter"),
        Line::from("  q / Ctrl+c             : Quit (Ctrl+c exits from all modes & modals)"),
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
