//! Ratatui modal overlay renderers for `ord-tui` (prompts, pickers, confirmations, help, errors).

use std::cell::Cell;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::App;
use crate::app_mouse::LayoutCache;
use crate::command_palette::CommandPaletteModal;
use crate::keymap::Keymap;
use crate::modal::{
    ActiveModal, ConfirmModal, LoadingModal, OutputModal, PickerModal, TextPromptModal,
};
use crate::sanitize::sanitize_display;
use crate::theme::Theme;

const SPINNER_FRAMES: [&str; 4] = ["|", "/", "-", "\\"];

struct ModalShell {
    header: Rect,
    body: Rect,
    footer: Rect,
}

fn render_modal_shell(
    frame: &mut Frame<'_>,
    area: Rect,
    title: String,
    border_style: Style,
    header_height: u16,
    footer_height: u16,
    cache: &mut LayoutCache,
) -> ModalShell {
    cache.modal_area = Some(area);
    frame.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let f_height = footer_height.min(inner.height);
    let h_height = header_height.min(inner.height.saturating_sub(f_height));
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(h_height),
            Constraint::Min(1),
            Constraint::Length(f_height),
        ])
        .split(inner);

    ModalShell {
        header: sections[0],
        body: sections[1],
        footer: sections[2],
    }
}

pub(crate) fn render_modal_with_cache(
    frame: &mut Frame<'_>,
    modal: &ActiveModal,
    spinner_tick: u64,
    picker_offset: &Cell<usize>,
    confirm_max_scroll: &Cell<Option<u16>>,
    cache: &mut LayoutCache,
    theme: &Theme,
) {
    match modal {
        ActiveModal::Loading(loading) => {
            render_loading_modal(frame, loading, spinner_tick, cache, theme);
        }
        ActiveModal::TextPrompt(prompt) => render_text_prompt_modal(frame, prompt, cache, theme),
        ActiveModal::Picker(picker) => {
            render_picker_modal(frame, picker, picker_offset, cache, theme);
        }
        ActiveModal::Confirm(confirm) => {
            render_confirm_modal(frame, confirm, confirm_max_scroll, cache, theme);
        }
        ActiveModal::CommandPalette(palette) => {
            render_command_palette_modal(frame, palette, picker_offset, cache, theme);
        }
        ActiveModal::Output(output) => {
            render_output_modal(frame, output, confirm_max_scroll, cache, theme);
        }
    }
}

fn render_loading_modal(
    frame: &mut Frame<'_>,
    modal: &LoadingModal,
    spinner_tick: u64,
    cache: &mut LayoutCache,
    theme: &Theme,
) {
    let area = bounded_centered_rect(78, 34, 62, 8, frame.area());
    let shell = render_modal_shell(
        frame,
        area,
        sanitize_display(&modal.title).into_owned(),
        Style::default().fg(theme.warning),
        1,
        1,
        cache,
    );

    let spinner = SPINNER_FRAMES[(spinner_tick as usize) % SPINNER_FRAMES.len()];
    let hint = if modal.cancel_slot.is_some() {
        "Esc: Cancel | Ctrl+c: Quit"
    } else {
        "Write in progress (cannot cancel with Esc) | Ctrl+c: Quit"
    };

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            format!(" {spinner} "),
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("Operation in progress", Style::default().fg(theme.warning)),
    ]));
    frame.render_widget(header, shell.header);

    let body =
        Paragraph::new(Line::from(sanitize_display(&modal.message))).wrap(Wrap { trim: false });
    frame.render_widget(body, shell.body);

    let footer = Paragraph::new(Line::from(Span::styled(
        sanitize_display(hint),
        Style::default().fg(theme.muted),
    )));
    frame.render_widget(footer, shell.footer);
}

fn render_text_prompt_modal(
    frame: &mut Frame<'_>,
    modal: &TextPromptModal,
    cache: &mut LayoutCache,
    theme: &Theme,
) {
    let area = if modal.multiline {
        bounded_centered_rect(76, 65, 58, 14, frame.area())
    } else {
        bounded_centered_rect(72, 38, 56, 9, frame.area())
    };
    let shell = render_modal_shell(
        frame,
        area,
        sanitize_display(&modal.title).into_owned(),
        Style::default().fg(theme.border_focused),
        2,
        1,
        cache,
    );

    let header = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&modal.prompt),
        Style::default()
            .fg(theme.warning)
            .add_modifier(Modifier::BOLD),
    )))
    .wrap(Wrap { trim: false });
    frame.render_widget(header, shell.header);

    let (cursor_line, cursor_col) = modal.cursor_line_col();
    let mut lines = Vec::new();
    let mut cursor_prefix_line = Line::from("");

    // Split on '\n' BEFORE calling sanitize_display on each line so internal
    // newlines render as real line breaks while unsafe controls stay escaped.
    for (line_idx, raw_line) in modal.input.split('\n').enumerate() {
        let prefix = if line_idx == 0 {
            Span::styled("> ", Style::default().fg(theme.accent))
        } else {
            Span::styled("  ", Style::default().fg(theme.muted))
        };

        let mut spans = vec![prefix.clone()];
        if line_idx == cursor_line {
            let line_char_len = raw_line.chars().count();
            let clamped_col = cursor_col.min(line_char_len);
            let before_end = raw_line
                .char_indices()
                .nth(clamped_col)
                .map(|(i, _)| i)
                .unwrap_or(raw_line.len());
            let before = &raw_line[..before_end];
            let mut prefix_spans = vec![prefix];
            if !before.is_empty() {
                let sanitized_before = sanitize_display(before);
                spans.push(Span::raw(sanitized_before.clone()));
                prefix_spans.push(Span::raw(sanitized_before));
            }
            if clamped_col < line_char_len {
                let after_cursor_start = raw_line
                    .char_indices()
                    .nth(clamped_col + 1)
                    .map(|(i, _)| i)
                    .unwrap_or(raw_line.len());
                let cur_slice = &raw_line[before_end..after_cursor_start];
                let after = &raw_line[after_cursor_start..];
                let sanitized_cur = sanitize_display(cur_slice);
                spans.push(Span::styled(
                    sanitized_cur.clone(),
                    Style::default().bg(theme.cursor_bg).fg(theme.cursor_fg),
                ));
                prefix_spans.push(Span::raw(sanitized_cur));
                if !after.is_empty() {
                    spans.push(Span::raw(sanitize_display(after)));
                }
            } else {
                spans.push(Span::styled("_", Style::default().fg(theme.accent)));
                prefix_spans.push(Span::raw("_"));
            }
            cursor_prefix_line = Line::from(prefix_spans);
        } else {
            spans.push(Span::raw(sanitize_display(raw_line)));
        }
        lines.push(Line::from(spans));
    }

    let body_width = shell.body.width.max(1);
    let rows_before = wrapped_lines_rows(&lines[..cursor_line], body_width);
    let cursor_line_rows = wrapped_line_rows(&cursor_prefix_line, body_width);
    let cursor_visual_row = rows_before.saturating_add(cursor_line_rows.saturating_sub(1));
    let viewport_height = usize::from(shell.body.height.max(1));
    let scroll_y =
        u16::try_from(cursor_visual_row.saturating_sub(viewport_height.saturating_sub(1)))
            .unwrap_or(u16::MAX);

    let body = Paragraph::new(lines)
        .scroll((scroll_y, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(body, shell.body);

    let footer = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&modal.hint),
        Style::default().fg(theme.muted),
    )));
    frame.render_widget(footer, shell.footer);
}

fn render_picker_modal(
    frame: &mut Frame<'_>,
    modal: &PickerModal,
    picker_offset: &Cell<usize>,
    cache: &mut LayoutCache,
    theme: &Theme,
) {
    let area = bounded_centered_rect(70, 55, 56, 12, frame.area());
    let shell = render_modal_shell(
        frame,
        area,
        sanitize_display(&modal.title).into_owned(),
        Style::default().fg(theme.border_focused),
        2,
        1,
        cache,
    );

    let subtitle = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&modal.subtitle),
        Style::default().fg(theme.warning),
    )))
    .wrap(Wrap { trim: false });
    frame.render_widget(subtitle, shell.header);

    let items: Vec<ListItem<'_>> = modal
        .items
        .iter()
        .map(|item| {
            let mut spans = vec![Span::raw(sanitize_display(&item.label))];
            if !item.detail.is_empty() {
                spans.push(Span::styled(
                    format!("  {}", sanitize_display(&item.detail)),
                    Style::default().fg(theme.muted),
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
            .bg(theme.highlight_bg)
            .fg(theme.highlight_fg)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_stateful_widget(list, shell.body, &mut list_state);
    picker_offset.set(list_state.offset());
    cache.picker_list_area = Some(shell.body);

    let footer = Paragraph::new(Line::from(Span::styled(
        "j/k/Up/Down/Wheel: Select | Enter/Double-click: Choose | Esc: Cancel",
        Style::default().fg(theme.accent),
    )));
    frame.render_widget(footer, shell.footer);
}

fn render_confirm_modal(
    frame: &mut Frame<'_>,
    modal: &ConfirmModal,
    max_scroll_cell: &Cell<Option<u16>>,
    cache: &mut LayoutCache,
    theme: &Theme,
) {
    let area = bounded_centered_rect(74, 65, 58, 14, frame.area());
    let shell = render_modal_shell(
        frame,
        area,
        sanitize_display(&modal.title).into_owned(),
        Style::default().fg(theme.border_focused),
        2,
        1,
        cache,
    );

    let header = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&modal.header),
        Style::default()
            .fg(theme.warning)
            .add_modifier(Modifier::BOLD),
    )))
    .wrap(Wrap { trim: false });
    frame.render_widget(header, shell.header);

    let body_lines: Vec<Line<'_>> = modal
        .lines
        .iter()
        .map(|line| {
            let clean = sanitize_display(line);
            if line.starts_with("@@") {
                Line::from(Span::styled(
                    clean,
                    Style::default()
                        .fg(theme.diff_hunk_header)
                        .add_modifier(Modifier::BOLD),
                ))
            } else if line.starts_with('+') && !line.starts_with("+++") {
                Line::from(Span::styled(clean, Style::default().fg(theme.diff_added)))
            } else if line.starts_with('-') && !line.starts_with("---") {
                Line::from(Span::styled(clean, Style::default().fg(theme.diff_deleted)))
            } else if line.starts_with("--- ") || line.starts_with("+++ ") {
                Line::from(Span::styled(
                    clean,
                    Style::default()
                        .fg(theme.diff_file_header)
                        .add_modifier(Modifier::BOLD),
                ))
            } else {
                Line::from(clean)
            }
        })
        .collect();
    let body_width = shell.body.width.max(1);
    let viewport_height = usize::from(shell.body.height.max(1));
    let total_rows = wrapped_lines_rows(&body_lines, body_width);
    let max_scroll = u16::try_from(total_rows.saturating_sub(viewport_height)).unwrap_or(u16::MAX);
    max_scroll_cell.set(Some(max_scroll));
    let effective_scroll = modal.scroll.min(max_scroll);
    let body = Paragraph::new(body_lines)
        .scroll((effective_scroll, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(body, shell.body);

    let footer = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&modal.confirm_prompt),
        Style::default().fg(theme.accent),
    )));
    frame.render_widget(footer, shell.footer);
}

fn render_command_palette_modal(
    frame: &mut Frame<'_>,
    modal: &CommandPaletteModal,
    list_offset: &Cell<usize>,
    cache: &mut LayoutCache,
    theme: &Theme,
) {
    let area = bounded_centered_rect(78, 72, 62, 16, frame.area());
    let title = format!(
        " Command Palette ({}/{}) ",
        modal.filtered.len(),
        modal.all_entries.len()
    );
    let shell = render_modal_shell(
        frame,
        area,
        title,
        Style::default().fg(theme.border_focused),
        1,
        1,
        cache,
    );

    let query_display = sanitize_display(&modal.query);
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            "> ",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(query_display),
        Span::styled("_", Style::default().fg(theme.accent)),
    ]));
    frame.render_widget(header, shell.header);

    let items: Vec<ListItem<'_>> = if modal.filtered.is_empty() {
        vec![ListItem::new(Span::styled(
            "No matching commands",
            Style::default().fg(theme.muted),
        ))]
    } else {
        modal
            .filtered
            .iter()
            .map(|&idx| {
                let entry = &modal.all_entries[idx];
                let mut spans = vec![Span::raw(sanitize_display(&entry.title))];
                spans.push(Span::styled(
                    format!("  [{}]", sanitize_display(&entry.scope)),
                    Style::default().fg(theme.muted),
                ));
                if !entry.keybinding.is_empty() {
                    spans.push(Span::styled(
                        format!("  <{}>", sanitize_display(&entry.keybinding)),
                        Style::default()
                            .fg(theme.accent)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                ListItem::new(Line::from(spans))
            })
            .collect()
    };

    let mut list_state = ListState::default().with_offset(list_offset.get());
    if !modal.filtered.is_empty() {
        list_state.select(Some(modal.selected));
    }
    let list = List::new(items).highlight_style(
        Style::default()
            .bg(theme.highlight_bg)
            .fg(theme.highlight_fg)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_stateful_widget(list, shell.body, &mut list_state);
    list_offset.set(list_state.offset());
    cache.picker_list_area = Some(shell.body);

    let footer = Paragraph::new(Line::from(Span::styled(
        "Type to search | Up/Down/Ctrl+n/p: Select | Enter: Run | Esc: Close",
        Style::default().fg(theme.accent),
    )));
    frame.render_widget(footer, shell.footer);
}

fn render_output_modal(
    frame: &mut Frame<'_>,
    modal: &OutputModal,
    max_scroll_cell: &Cell<Option<u16>>,
    cache: &mut LayoutCache,
    theme: &Theme,
) {
    let area = bounded_centered_rect(80, 74, 60, 14, frame.area());
    let shell = render_modal_shell(
        frame,
        area,
        sanitize_display(&modal.title).into_owned(),
        Style::default().fg(theme.border_focused),
        1,
        1,
        cache,
    );

    let header = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&modal.header),
        Style::default()
            .fg(theme.warning)
            .add_modifier(Modifier::BOLD),
    )));
    frame.render_widget(header, shell.header);

    let body_lines: Vec<Line<'_>> = modal
        .lines
        .iter()
        .map(|line| Line::from(sanitize_display(line).into_owned()))
        .collect();
    let body_width = shell.body.width.max(1);
    let viewport_height = usize::from(shell.body.height.max(1));
    let total_rows = wrapped_lines_rows(&body_lines, body_width);
    let max_scroll = u16::try_from(total_rows.saturating_sub(viewport_height)).unwrap_or(u16::MAX);
    max_scroll_cell.set(Some(max_scroll));
    let effective_scroll = modal.scroll.min(max_scroll);
    let body = Paragraph::new(body_lines)
        .scroll((effective_scroll, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(body, shell.body);

    let footer = Paragraph::new(Line::from(Span::styled(
        "j/k/PgUp/PgDn: Scroll | Enter/q/Esc: Close",
        Style::default().fg(theme.accent),
    )));
    frame.render_widget(footer, shell.footer);
}

pub(crate) fn render_help_modal_with_cache(
    frame: &mut Frame<'_>,
    scroll: u16,
    max_scroll_cell: &Cell<Option<u16>>,
    cache: &mut LayoutCache,
    theme: &Theme,
    keymap: &Keymap,
) {
    let area = bounded_centered_rect(86, 92, 68, 18, frame.area());
    let shell = render_modal_shell(
        frame,
        area,
        " Help ".to_owned(),
        Style::default().fg(theme.border_focused),
        1,
        1,
        cache,
    );

    let header = Paragraph::new(Line::from(Span::styled(
        sanitize_display(
            "Ordinality TUI Keybindings & Mouse Controls (all reads & mutations via `ord --json`)",
        ),
        Style::default()
            .fg(theme.warning)
            .add_modifier(Modifier::BOLD),
    )));
    frame.render_widget(header, shell.header);

    let help_entries = keymap.help_entries();
    let lines: Vec<Line<'_>> = help_entries
        .iter()
        .map(|entry| Line::from(sanitize_display(entry).into_owned()))
        .collect();
    let body_width = shell.body.width.max(1);
    let viewport_height = usize::from(shell.body.height.max(1));
    let total_rows = wrapped_lines_rows(&lines, body_width);
    let body = Paragraph::new(lines).wrap(Wrap { trim: false });
    let max_scroll = u16::try_from(total_rows.saturating_sub(viewport_height)).unwrap_or(u16::MAX);
    max_scroll_cell.set(Some(max_scroll));
    let effective_scroll = scroll.min(max_scroll);

    frame.render_widget(body.scroll((effective_scroll, 0)), shell.body);

    let footer_text = format!(
        "j/k/PgUp/PgDn/g/G: Scroll ({}/{}) | ?/q/Esc: Close",
        effective_scroll.saturating_add(1),
        max_scroll.saturating_add(1),
    );
    let footer = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&footer_text).into_owned(),
        Style::default().fg(theme.accent),
    )));
    frame.render_widget(footer, shell.footer);
}

pub(crate) fn render_error_inspector_modal_with_cache(
    frame: &mut Frame<'_>,
    app: &App,
    cache: &mut LayoutCache,
) {
    let theme = &app.theme;
    let area = bounded_centered_rect(86, 90, 68, 16, frame.area());
    let shell = render_modal_shell(
        frame,
        area,
        " Error Inspector ".to_owned(),
        Style::default().fg(theme.error),
        1,
        1,
        cache,
    );

    let recorded_count = app.error_history.len();
    let header_text = if recorded_count > 0 {
        format!(
            "Recorded errors: {recorded_count} (newest first, max {})",
            crate::app::MAX_ERROR_HISTORY
        )
    } else if app.banner.as_ref().is_some_and(|b| b.is_error) {
        "Active error banner".to_owned()
    } else {
        "Recorded errors: 0".to_owned()
    };
    let header = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&header_text).into_owned(),
        Style::default()
            .fg(theme.warning)
            .add_modifier(Modifier::BOLD),
    )));
    frame.render_widget(header, shell.header);

    let mut lines: Vec<Line<'_>> = Vec::new();
    if !app.error_history.is_empty() {
        for (idx, entry) in app.error_history.iter().rev().enumerate() {
            if idx > 0 {
                lines.push(Line::from(""));
            }
            let num = recorded_count.saturating_sub(idx);
            lines.push(Line::from(vec![
                Span::styled(
                    format!("#{num} [{}] ", sanitize_display(entry.tab.title())),
                    Style::default()
                        .fg(theme.error)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(sanitize_display(&entry.message)),
            ]));
            if let Some(hint) = entry.hint.as_deref() {
                lines.push(Line::from(vec![
                    Span::styled("  Hint: ", Style::default().fg(theme.warning)),
                    Span::raw(sanitize_display(hint)),
                ]));
            }
        }
    } else if let Some(banner) = app.banner.as_ref().filter(|b| b.is_error) {
        lines.push(Line::from(vec![
            Span::styled(
                "#1 [Active] ",
                Style::default()
                    .fg(theme.error)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(sanitize_display(&banner.message)),
        ]));
        if let Some(hint) = banner.hint.as_deref() {
            lines.push(Line::from(vec![
                Span::styled("  Hint: ", Style::default().fg(theme.warning)),
                Span::raw(sanitize_display(hint)),
            ]));
        }
    } else {
        lines.push(Line::from(Span::styled(
            "No errors recorded in this session.",
            Style::default().fg(theme.muted),
        )));
    }

    let body_width = shell.body.width.max(1);
    let viewport_height = usize::from(shell.body.height.max(1));
    let total_rows = wrapped_lines_rows(&lines, body_width);
    let body = Paragraph::new(lines).wrap(Wrap { trim: false });
    let max_scroll = u16::try_from(total_rows.saturating_sub(viewport_height)).unwrap_or(u16::MAX);
    app.error_inspector_max_scroll.set(Some(max_scroll));
    let effective_scroll = app.error_inspector_scroll.min(max_scroll);

    frame.render_widget(body.scroll((effective_scroll, 0)), shell.body);

    let footer_text = format!(
        "j/k/PgUp/PgDn/g/G: Scroll ({}/{}) | E/q/Esc: Close",
        effective_scroll.saturating_add(1),
        max_scroll.saturating_add(1),
    );
    let footer = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&footer_text).into_owned(),
        Style::default().fg(theme.accent),
    )));
    frame.render_widget(footer, shell.footer);
}

pub(crate) fn wrapped_lines_rows(lines: &[Line<'_>], max_width: u16) -> usize {
    lines
        .iter()
        .map(|line| wrapped_line_rows(line, max_width))
        .sum()
}

pub(crate) fn wrapped_line_rows(line: &Line<'_>, max_width: u16) -> usize {
    let width = usize::from(max_width);
    if width == 0 {
        return 0;
    }
    if line.width() <= width {
        return 1;
    }
    let mut text = String::new();
    for span in &line.spans {
        text.push_str(span.content.as_ref());
    }
    wrapped_str_rows(&text, width)
}

fn wrapped_str_rows(text: &str, max_width: usize) -> usize {
    if text.is_empty() {
        return 1;
    }
    let mut rows = 1usize;
    let mut col = 0usize;
    let mut idx = 0usize;
    let bytes = text.as_bytes();
    while idx < bytes.len() {
        let is_space = text[idx..].chars().next().is_some_and(char::is_whitespace);
        let start = idx;
        while idx < bytes.len() {
            let ch = text[idx..].chars().next().unwrap_or(' ');
            if ch.is_whitespace() != is_space {
                break;
            }
            idx += ch.len_utf8();
        }
        let token = &text[start..idx];
        let token_w = Span::raw(token).width();
        if is_space {
            if col + token_w <= max_width {
                col += token_w;
            } else {
                let mut rem = token_w;
                while rem > 0 {
                    let space_left = max_width.saturating_sub(col);
                    if space_left == 0 {
                        rows += 1;
                        col = 0;
                        continue;
                    }
                    if rem <= space_left {
                        col += rem;
                        rem = 0;
                    } else {
                        rem -= space_left;
                        rows += 1;
                        col = 0;
                    }
                }
            }
        } else if col + token_w <= max_width {
            col += token_w;
        } else if token_w <= max_width {
            rows += 1;
            col = token_w;
        } else {
            if col > 0 {
                rows += 1;
                col = 0;
            }
            for ch in token.chars() {
                let mut buf = [0u8; 4];
                let ch_w = Span::raw(&*ch.encode_utf8(&mut buf)).width();
                if col + ch_w > max_width && col > 0 {
                    rows += 1;
                    col = ch_w;
                } else {
                    col += ch_w;
                }
            }
        }
    }
    rows
}

pub(crate) fn bounded_centered_rect(
    percent_x: u16,
    percent_y: u16,
    min_width: u16,
    min_height: u16,
    area: Rect,
) -> Rect {
    let pct_w = ((u32::from(area.width) * u32::from(percent_x.min(100))) / 100) as u16;
    let pct_h = ((u32::from(area.height) * u32::from(percent_y.min(100))) / 100) as u16;
    let width = pct_w.max(min_width).min(area.width);
    let height = pct_h.max(min_height).min(area.height);
    let x = area.x.saturating_add(area.width.saturating_sub(width) / 2);
    let y = area
        .y
        .saturating_add(area.height.saturating_sub(height) / 2);
    Rect::new(x, y, width, height)
}
