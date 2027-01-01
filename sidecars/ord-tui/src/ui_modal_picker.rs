//! Ratatui renderers for filterable [`PickerModal`] and [`CommandPaletteModal`] overlays.

use std::cell::Cell;

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{List, ListItem, ListState, Paragraph};
use ratatui::Frame;

use crate::app_mouse::LayoutCache;
use crate::command_palette::CommandPaletteModal;
use crate::keymap::{Action, Keymap};
use crate::modal::PickerModal;
use crate::sanitize::sanitize_display;
use crate::theme::Theme;
use crate::ui_modals::{bounded_centered_rect, render_modal_shell};

pub(crate) fn render_picker_modal(
    frame: &mut Frame<'_>,
    modal: &PickerModal,
    picker_offset: &Cell<usize>,
    cache: &mut LayoutCache,
    theme: &Theme,
    keymap: &Keymap,
) {
    let area = bounded_centered_rect(70, 55, 56, 12, frame.area());
    let title = if modal.query.is_empty() {
        sanitize_display(&modal.title).into_owned()
    } else {
        format!(
            "{} ({}/{}) ",
            sanitize_display(modal.title.trim_end()),
            modal.filtered.len(),
            modal.items.len()
        )
    };
    let shell = render_modal_shell(
        frame,
        area,
        title,
        Style::default().fg(theme.border_focused),
        2,
        1,
        cache,
    );

    let filter_key = sanitize_display(&keymap.primary_key(Action::Filter)).into_owned();
    let cancel_key = sanitize_display(&keymap.primary_key(Action::CancelOrClear)).into_owned();
    let filter_line = if modal.filter_active {
        Line::from(vec![
            Span::styled(
                "Filter: ",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(sanitize_display(&modal.query)),
            Span::styled("_", Style::default().fg(theme.accent)),
        ])
    } else if !modal.query.is_empty() {
        Line::from(vec![
            Span::styled("Filter: ", Style::default().fg(theme.accent)),
            Span::raw(sanitize_display(&modal.query)),
            Span::styled(
                format!("  ({filter_key}: edit, {cancel_key}: clear)"),
                Style::default().fg(theme.muted),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled("Filter: ", Style::default().fg(theme.accent)),
            Span::styled(
                format!("(press {filter_key} to filter)"),
                Style::default().fg(theme.muted),
            ),
        ])
    };
    let header = Paragraph::new(vec![
        Line::from(Span::styled(
            sanitize_display(&modal.subtitle),
            Style::default().fg(theme.warning),
        )),
        filter_line,
    ]);
    frame.render_widget(header, shell.header);

    let items: Vec<ListItem<'_>> = if modal.filtered.is_empty() {
        vec![ListItem::new(Span::styled(
            "No matching items",
            Style::default().fg(theme.muted),
        ))]
    } else {
        modal
            .filtered
            .iter()
            .filter_map(|&idx| modal.items.get(idx))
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
            .collect()
    };

    let mut list_state = ListState::default().with_offset(picker_offset.get());
    if !modal.filtered.is_empty() {
        list_state.select(Some(modal.selected.min(modal.filtered.len() - 1)));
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

    let footer_text = keymap.picker_modal_footer(modal.filter_active);
    let footer = Paragraph::new(Line::from(Span::styled(
        sanitize_display(&footer_text).into_owned(),
        Style::default().fg(theme.accent),
    )));
    frame.render_widget(footer, shell.footer);
}

pub(crate) fn render_command_palette_modal(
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
                let title_span = if entry.active_on_tab {
                    Span::raw(sanitize_display(&entry.title))
                } else {
                    Span::styled(
                        sanitize_display(&entry.title),
                        Style::default().fg(theme.muted),
                    )
                };
                let mut spans = vec![title_span];
                spans.push(Span::styled(
                    format!("  [{}]", sanitize_display(&entry.scope)),
                    Style::default().fg(theme.muted),
                ));
                if !entry.keybinding.is_empty() {
                    let key_style = if entry.active_on_tab {
                        Style::default()
                            .fg(theme.accent)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(theme.muted)
                    };
                    spans.push(Span::styled(
                        format!("  <{}>", sanitize_display(&entry.keybinding)),
                        key_style,
                    ));
                }
                ListItem::new(Line::from(spans))
            })
            .collect()
    };

    let mut list_state = ListState::default().with_offset(list_offset.get());
    if !modal.filtered.is_empty() {
        list_state.select(Some(modal.selected.min(modal.filtered.len() - 1)));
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
        "Type to search | Up/Down/Ctrl+n/p: Select | Enter/Dbl-click: Run | Esc: Clear/Close",
        Style::default().fg(theme.accent),
    )));
    frame.render_widget(footer, shell.footer);
}
