//! Integration tests for command palette active-tab ranking, filterable `PickerModal`,
//! runtime `ThemePreset` switching, dynamic keymap-driven `footer_hints`, catalog-driven
//! `help_entries`, and display sanitization.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::command_palette::build_palette_entries;
use ord_tui::keymap::{Action, Keymap};
use ord_tui::modal::{ActiveModal, PickerAction, PickerItem, PickerModal};
use ord_tui::theme::{Theme, ThemePreset};
use ord_tui::ui;

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord"),
        PathBuf::from("/tmp/ord-tui-palette-picker-test"),
        "5s".to_owned(),
    )
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn keymap_with(overrides: &[(&str, &str)]) -> Keymap {
    let mut km = Keymap::default();
    for &(name, binding) in overrides {
        let action = Action::from_name(name).expect("valid action name");
        km.set_action_bindings(action, &[binding.to_owned()])
            .expect("valid key binding");
    }
    km
}

fn item(label: &str, value: &str) -> PickerItem {
    PickerItem {
        label: label.to_owned(),
        detail: String::new(),
        value: value.to_owned(),
    }
}

fn render_at(app: &mut App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal.draw(|frame| ui::draw(frame, app)).expect("draw");
    let buf = terminal.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn mouse_click(column: u16, row: u16) -> MouseEvent {
    MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column,
        row,
        modifiers: KeyModifiers::NONE,
    }
}

fn mouse_scroll_down(column: u16, row: u16) -> MouseEvent {
    MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    }
}

#[test]
fn command_palette_ranks_active_tab_actions_shows_live_keys_and_guards_inactive() {
    let mut app = App::new_offline(dummy_client(), None);
    app.keymap = keymap_with(&[("switch_theme", "F5"), ("command_palette", "Ctrl+k")]);

    // On Tab::Diff, ToggleHunk is active and ranked above PR actions.
    app.active_tab = Tab::Diff;
    app.handle_key(ctrl('k'));
    let Some(ActiveModal::CommandPalette(palette)) = &app.modal else {
        panic!("expected remapped Ctrl+k to open CommandPalette");
    };
    let hunk_pos = palette
        .all_entries
        .iter()
        .position(|e| e.title == Action::ToggleHunk.meta().title)
        .expect("ToggleHunk entry");
    let pr_pos = palette
        .all_entries
        .iter()
        .position(|e| e.title == Action::PrSync.meta().title)
        .expect("PrSync entry");
    assert!(palette.all_entries[hunk_pos].active_on_tab);
    assert!(!palette.all_entries[pr_pos].active_on_tab);
    assert!(
        hunk_pos < pr_pos,
        "active-tab action should rank ahead of inactive-tab action on Diff"
    );

    // Live remapped keybinding label appears in palette rendering.
    for ch in "theme".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    let screen = render_at(&mut app, 110, 28);
    assert!(
        screen.contains("F5"),
        "command palette should display live remapped keybinding F5:\n{screen}"
    );

    // Ctrl+w deletes the last word; first Esc clears non-empty query; second Esc closes.
    app.handle_key(key(KeyCode::Char(' ')));
    app.handle_key(key(KeyCode::Char('x')));
    app.handle_key(ctrl('w'));
    if let Some(ActiveModal::CommandPalette(p)) = &app.modal {
        assert_eq!(p.query, "theme ");
    } else {
        panic!("palette should stay open after Ctrl+w");
    }
    app.handle_key(key(KeyCode::Esc));
    if let Some(ActiveModal::CommandPalette(p)) = &app.modal {
        assert!(p.query.is_empty(), "first Esc should clear non-empty query");
    } else {
        panic!("first Esc with non-empty query should not close palette");
    }
    app.handle_key(key(KeyCode::Esc));
    assert!(
        app.modal.is_none(),
        "second Esc on empty query should close"
    );

    // On Tab::PullRequests, PrSync is active and ranks ahead of ToggleHunk.
    app.active_tab = Tab::PullRequests;
    let pr_entries = build_palette_entries(&app.keymap, &[], Tab::PullRequests);
    let pr_idx = pr_entries
        .iter()
        .position(|e| e.title == Action::PrSync.meta().title)
        .unwrap();
    let hunk_idx = pr_entries
        .iter()
        .position(|e| e.title == Action::ToggleHunk.meta().title)
        .unwrap();
    assert!(pr_entries[pr_idx].active_on_tab);
    assert!(!pr_entries[hunk_idx].active_on_tab);
    assert!(pr_idx < hunk_idx);

    // Inactive-tab action without a primary_tab (ScrollLeft on Tab::Status) surfaces a banner
    // instead of silently executing.
    app.active_tab = Tab::Status;
    app.handle_key(ctrl('k'));
    for ch in "scroll code left".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(app.modal.is_none());
    let banner = app
        .banner
        .as_ref()
        .expect("inactive action without primary_tab must surface an informational banner");
    assert!(
        banner.message.contains("only active on"),
        "unexpected banner message: {}",
        banner.message
    );
}

#[test]
fn picker_modal_supports_live_filtering_editing_two_stage_esc_and_filtered_mouse() {
    let mut app = App::new_offline(dummy_client(), None);
    let items = vec![
        item("Alpha One", "alpha"),
        item("Beta Two", "beta"),
        item("Gamma Three", "gamma"),
        item("Dark Theme", "dark"),
        item("High-Contrast Theme", "high-contrast"),
    ];
    app.modal = Some(ActiveModal::Picker(PickerModal::new(
        "Test Picker",
        "Type to filter",
        items,
        PickerAction::SelectTheme,
    )));

    // Press '/' to activate filter mode, then type to filter live (case-insensitive substring).
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "high".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    if let Some(ActiveModal::Picker(picker)) = &app.modal {
        assert!(picker.filter_active);
        assert_eq!(picker.query, "high");
        assert_eq!(picker.filtered, vec![4]);
    } else {
        panic!("expected PickerModal");
    }

    // Backspace / Ctrl+w / Ctrl+u editing.
    app.handle_key(key(KeyCode::Backspace));
    if let Some(ActiveModal::Picker(picker)) = &app.modal {
        assert_eq!(picker.query, "hig");
    }
    app.handle_key(key(KeyCode::Char(' ')));
    app.handle_key(key(KeyCode::Char('z')));
    app.handle_key(ctrl('w'));
    if let Some(ActiveModal::Picker(picker)) = &app.modal {
        assert_eq!(picker.query, "hig ");
    }
    app.handle_key(ctrl('u'));
    if let Some(ActiveModal::Picker(picker)) = &app.modal {
        assert!(picker.query.is_empty());
        assert_eq!(picker.filtered.len(), 5);
    }

    // Navigation with Down / Up / Ctrl+n / Ctrl+p.
    app.handle_key(key(KeyCode::Down));
    app.handle_key(ctrl('n'));
    if let Some(ActiveModal::Picker(picker)) = &app.modal {
        assert_eq!(picker.selected, 2);
    }
    app.handle_key(ctrl('p'));
    app.handle_key(key(KeyCode::Up));
    if let Some(ActiveModal::Picker(picker)) = &app.modal {
        assert_eq!(picker.selected, 0);
    }

    // Two-stage Esc: first clears query and exits filter mode, second closes modal.
    app.handle_key(key(KeyCode::Char('t')));
    app.handle_key(key(KeyCode::Char('h')));
    app.handle_key(key(KeyCode::Esc));
    if let Some(ActiveModal::Picker(picker)) = &app.modal {
        assert!(!picker.filter_active);
        assert!(picker.query.is_empty());
        assert_eq!(picker.filtered.len(), 5);
    } else {
        panic!("first Esc should clear non-empty picker query");
    }
    app.handle_key(key(KeyCode::Esc));
    assert!(app.modal.is_none());

    // Filtered mouse double-click activates the *filtered* item (High-Contrast),
    // not unfiltered index 0 (Dark).
    app.modal = Some(ActiveModal::Picker(PickerModal::new(
        "Theme Picker",
        "Pick a theme",
        vec![
            item("Dark", "dark"),
            item("Light", "light"),
            item("High-Contrast", "high-contrast"),
        ],
        PickerAction::SelectTheme,
    )));
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "high".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    let screen = render_at(&mut app, 100, 24);
    assert!(screen.contains("Filter: high"));
    assert!(screen.contains("High-Contrast"));

    // Wheel scroll on a 1-item filtered list stays clamped at 0.
    app.handle_mouse(mouse_scroll_down(50, 8));
    if let Some(ActiveModal::Picker(picker)) = &app.modal {
        assert_eq!(picker.selected, 0);
    }

    // Double-click row 0 of the filtered body (y = 8 at 100x24) applies HighContrast!
    app.handle_mouse(mouse_click(50, 8));
    app.handle_mouse(mouse_click(50, 8));
    assert!(app.modal.is_none());
    assert_eq!(app.theme, Theme::from_preset(ThemePreset::HighContrast));
}

#[test]
fn runtime_theme_switch_via_shortcut_and_command_palette_updates_theme_in_memory() {
    let mut app = App::new_offline(dummy_client(), None);
    assert_eq!(app.theme, Theme::from_preset(ThemePreset::Dark));

    // Press 'T' to open the theme picker, press '/' to filter "light", and confirm.
    app.handle_key(key(KeyCode::Char('T')));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "light".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(app.modal.is_none());
    assert_eq!(app.theme, Theme::from_preset(ThemePreset::Light));

    // Switch to High-Contrast via Command Palette (`Ctrl+p`) using subsequence matching ("hc").
    app.handle_key(ctrl('p'));
    for ch in "switch theme".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "hc".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(app.modal.is_none());
    assert_eq!(app.theme, Theme::from_preset(ThemePreset::HighContrast));

    // Ctrl+c always exits even when PickerModal is open.
    app.handle_key(key(KeyCode::Char('T')));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    app.handle_key(ctrl('c'));
    assert!(app.should_quit);
}

#[test]
fn dynamic_footer_hints_reflect_custom_keymap_and_fit_narrow_widths() {
    let mut app = App::new_offline(dummy_client(), None);
    app.keymap = keymap_with(&[
        ("quit", "Q"),
        ("help", "F1"),
        ("refresh", "F5"),
        ("command_palette", "Ctrl+k"),
        ("pr_sync", "s"),
        ("pr_ready", "R"),
    ]);

    // Wide Status footer reflects remapped keys.
    app.active_tab = Tab::Status;
    let wide_status = render_at(&mut app, 140, 24);
    assert!(wide_status.contains("Ctrl+k: Cmd"), "{wide_status}");
    assert!(wide_status.contains("F5: Refresh"), "{wide_status}");
    assert!(wide_status.contains("F1: Help"), "{wide_status}");
    assert!(wide_status.contains("Q: Quit"), "{wide_status}");

    // Narrow 80-col PullRequests footer reflects remapped PR keys and fits cleanly.
    app.active_tab = Tab::PullRequests;
    let narrow_pr = render_at(&mut app, 80, 24);
    assert!(narrow_pr.contains("s:Sync"), "{narrow_pr}");
    assert!(narrow_pr.contains("R:Rdy"), "{narrow_pr}");
    assert!(narrow_pr.contains("F1:Help"), "{narrow_pr}");
    assert!(narrow_pr.contains("Q:Quit"), "{narrow_pr}");
}

#[test]
fn action_meta_catalog_and_help_entries_stay_aligned_and_sanitize_modal_display() {
    // Every Action in Action::ALL has non-empty catalog metadata.
    for &action in Action::ALL {
        let meta = action.meta();
        assert_eq!(meta.action, action);
        assert!(!meta.title.is_empty());
        assert!(!meta.category.is_empty());
        assert!(!meta.scope.is_empty());
    }

    // Custom keybinding updates help_entries dynamically.
    let km = keymap_with(&[("switch_theme", "F6")]);
    let help = km.help_entries().join("\n");
    assert!(
        help.contains("F6"),
        "help_entries must reflect remapped SwitchTheme key:\n{help}"
    );

    // PickerModal sanitizes ESC/ANSI and BiDi sequences in title, items, and typed query.
    let mut app = App::new_offline(dummy_client(), None);
    let mut picker = PickerModal::new(
        "Pick \x1b[31mRed\x1b[0m \u{202e}rtl",
        "Sub \x1b[32mGreen",
        vec![item("Item \x1b[31mdanger\u{202e}name", "v")],
        PickerAction::SelectTheme,
    );
    picker.query = "\x1b[33m\u{202e}q".to_owned();
    app.modal = Some(ActiveModal::Picker(picker));
    let screen = render_at(&mut app, 100, 24);
    assert!(
        !screen.contains('\x1b'),
        "raw ESC must never appear in rendered picker:\n{screen}"
    );
    assert!(
        !screen.contains('\u{202e}'),
        "raw BiDi override must never appear in rendered picker:\n{screen}"
    );
}
