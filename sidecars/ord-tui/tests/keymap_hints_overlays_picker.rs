//! Tests for dynamic keymap-driven footer hints across all 11 tabs, custom keymap
//! overlay/modal dispatch, and explicit-mode searchable `PickerModal` navigation.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::backend::TestBackend;
use ratatui::text::Span;
use ratatui::Terminal;

use ord_tui::app::{App, PaneFocus, Tab};
use ord_tui::client::OrdClient;
use ord_tui::keymap::{Action, Keymap};
use ord_tui::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, PickerAction, PickerItem, PickerModal,
};
use ord_tui::theme::{Theme, ThemePreset};
use ord_tui::ui;

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord"),
        PathBuf::from("/tmp/ord-tui-keymap-hints-test"),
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
fn footer_hints_cover_all_11_tabs_and_right_pane_without_overflow() {
    let km = keymap_with(&[
        ("help", "F1"),
        ("quit", "Q"),
        ("refresh", "F5"),
        ("save", "W"),
        ("open_diff", "V"),
        ("open_evolog", "O"),
        ("toggle_hunk", "t"),
        ("conflict_resolve_hunk", "H"),
        ("agent_diff", "D"),
        ("toggle_pane", "p"),
        ("pr_sync", "Y"),
        ("watch_toggle", "L"),
        ("op_restore", "Z"),
        ("pane_search", "S"),
        ("search_next", "]"),
        ("search_prev", "["),
    ]);

    let tab_expected: &[(Tab, &str)] = &[
        (Tab::Status, "W: Save"),
        (Tab::Log, "V: Diff"),
        (Tab::Diff, "t: Toggle"),
        (Tab::Blame, "O: Evolog"),
        (Tab::Evolog, "V: Diff"),
        (Tab::Conflicts, "H: Hunk"),
        (Tab::Agents, "D: Diff"),
        (Tab::ProofAndWaves, "p: Switch pane"),
        (Tab::PullRequests, "Y: Sync"),
        (Tab::Workspaces, "L: Watch"),
        (Tab::Oplog, "Z: Restore Op"),
    ];
    assert_eq!(tab_expected.len(), Tab::ALL.len());

    for &(tab, expected_wide) in tab_expected {
        let wide = km.footer_hints(tab, PaneFocus::Left, false, 160);
        assert!(
            wide.contains(expected_wide),
            "tab {tab:?} wide hints missing `{expected_wide}`: {wide}"
        );
        assert!(
            wide.contains("F1: Help") && wide.contains("Q: Quit"),
            "tab {tab:?} wide hints missing remapped Help/Quit: {wide}"
        );
        assert!(
            Span::raw(&wide).width() <= 160,
            "tab {tab:?} wide hints overflowed 160 cols: {wide}"
        );

        for narrow_w in [80u16, 60, 40, 20, 8] {
            let narrow = km.footer_hints(tab, PaneFocus::Left, false, narrow_w);
            let cell_w = Span::raw(&narrow).width();
            assert!(
                cell_w <= usize::from(narrow_w),
                "tab {tab:?} hints ({cell_w} cells) overflowed {narrow_w}: `{narrow}`"
            );
            assert!(
                !narrow.is_empty(),
                "tab {tab:?} hints at width {narrow_w} must not be empty"
            );
        }
    }

    // Right-pane focus with and without active search on a split tab.
    let right_idle = km.footer_hints(Tab::Diff, PaneFocus::Right, false, 140);
    assert!(right_idle.contains("S: Search pane"), "{right_idle}");
    assert!(right_idle.contains("p: Switch pane"), "{right_idle}");
    assert!(Span::raw(&right_idle).width() <= 140);

    let right_search = km.footer_hints(Tab::Diff, PaneFocus::Right, true, 140);
    assert!(
        right_search.contains("]/[: Next/Prev match"),
        "{right_search}"
    );
    assert!(Span::raw(&right_search).width() <= 140);

    let right_narrow = km.footer_hints(Tab::Diff, PaneFocus::Right, true, 50);
    assert!(Span::raw(&right_narrow).width() <= 50, "{right_narrow}");
}

#[test]
fn custom_keymap_works_across_help_error_inspector_confirm_and_error_badge() {
    let mut app = App::new_offline(dummy_client(), None);
    app.keymap = keymap_with(&[
        ("move_down", "s"),
        ("move_up", "w"),
        ("jump_top", "t"),
        ("jump_bottom", "b"),
        ("half_page_down", "Ctrl+f"),
        ("half_page_up", "Ctrl+b"),
        ("help", "F1"),
        ("error_inspector", "F3"),
        ("quit", "X"),
    ]);

    // Error badge title in main footer reflects remapped ErrorInspector key (`F3`).
    app.record_error(Tab::Status, "boom one", Some("fix one".to_owned()));
    app.banner = Some(ord_tui::app::Banner {
        is_error: true,
        message: "boom one".to_owned(),
        hint: Some("fix one".to_owned()),
    });
    let err_screen = render_at(&mut app, 100, 24);
    assert!(
        err_screen.contains("F3: Errors"),
        "error banner title must use remapped ErrorInspector key F3:\n{err_screen}"
    );
    app.banner = None;

    // 1. Help overlay: custom move_down/move_up/jump_bottom/jump_top/half_page/close + footer.
    app.handle_key(key(KeyCode::F(1)));
    assert!(app.show_help);
    let help_screen = render_at(&mut app, 100, 20);
    assert!(
        help_screen.contains("s/w/") && help_screen.contains("F1/X/Esc: Close"),
        "help footer must reflect remapped keys:\n{help_screen}"
    );
    app.handle_key(key(KeyCode::Char('s')));
    assert_eq!(app.help_scroll, 1);
    app.handle_key(ctrl('f'));
    assert!(app.help_scroll > 1);
    app.handle_key(key(KeyCode::Char('w')));
    let after_up = app.help_scroll;
    app.handle_key(key(KeyCode::Char('b')));
    assert!(app.help_scroll >= after_up);
    app.handle_key(key(KeyCode::Char('t')));
    assert_eq!(app.help_scroll, 0);
    app.handle_key(key(KeyCode::Char('X')));
    assert!(!app.show_help, "remapped quit key should close Help");

    // 2. Error Inspector overlay: custom scroll/jump/close + footer.
    for i in 0..30 {
        app.record_error(Tab::Status, format!("error #{i}"), Some("hint".to_owned()));
    }
    app.handle_key(key(KeyCode::F(3)));
    assert!(app.show_error_inspector);
    let ei_screen = render_at(&mut app, 100, 16);
    assert!(
        ei_screen.contains("s/w/") && ei_screen.contains("F3/X/Esc: Close"),
        "error inspector footer must reflect remapped keys:\n{ei_screen}"
    );
    app.handle_key(key(KeyCode::Char('s')));
    assert_eq!(app.error_inspector_scroll, 1);
    app.handle_key(key(KeyCode::Char('b')));
    assert!(app.error_inspector_scroll > 1);
    app.handle_key(key(KeyCode::Char('t')));
    assert_eq!(app.error_inspector_scroll, 0);
    app.handle_key(key(KeyCode::F(3)));
    assert!(
        !app.show_error_inspector,
        "remapped error_inspector key should close Error Inspector"
    );

    // 3. Confirm modal: custom scroll/jump/quit + footer.
    let lines: Vec<String> = (0..40).map(|i| format!("preview line {i}")).collect();
    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: " Confirm ".to_owned(),
        header: "Dry-run preview".to_owned(),
        lines,
        confirm_prompt: "Press [y] to confirm".to_owned(),
        scroll: 0,
        action: ConfirmAction::Undo,
    }));
    let confirm_screen = render_at(&mut app, 100, 18);
    assert!(
        confirm_screen.contains("s/w/") && confirm_screen.contains("X/Esc: Cancel"),
        "confirm footer must reflect remapped keys:\n{confirm_screen}"
    );
    app.handle_key(key(KeyCode::Char('s')));
    if let Some(ActiveModal::Confirm(c)) = &app.modal {
        assert_eq!(c.scroll, 1);
    } else {
        panic!("expected ConfirmModal");
    }
    app.handle_key(key(KeyCode::Char('b')));
    if let Some(ActiveModal::Confirm(c)) = &app.modal {
        assert!(c.scroll > 1);
    } else {
        panic!("expected ConfirmModal");
    }
    app.handle_key(key(KeyCode::Char('t')));
    if let Some(ActiveModal::Confirm(c)) = &app.modal {
        assert_eq!(c.scroll, 0);
    } else {
        panic!("expected ConfirmModal");
    }
    app.handle_key(key(KeyCode::Char('X')));
    assert!(
        app.modal.is_none(),
        "remapped quit key should cancel ConfirmModal"
    );
}

#[test]
fn picker_supports_custom_keymap_paging_jump_explicit_filter_empty_guard_and_mouse() {
    let mut app = App::new_offline(dummy_client(), None);
    app.keymap = keymap_with(&[
        ("move_down", "s"),
        ("move_up", "w"),
        ("jump_top", "t"),
        ("jump_bottom", "b"),
        ("filter", "f"),
        ("quit", "X"),
    ]);

    let items: Vec<PickerItem> = (0..25)
        .map(|i| PickerItem {
            label: format!("branch-{i:02}"),
            detail: if i == 17 {
                "target-feature-detail".to_owned()
            } else {
                format!("commit {i:02}")
            },
            value: if i == 17 {
                "high-contrast".to_owned()
            } else {
                "dark".to_owned()
            },
        })
        .collect();

    app.modal = Some(ActiveModal::Picker(PickerModal::new(
        " Switch Branch ",
        "Select a branch:",
        items,
        PickerAction::SelectTheme,
    )));

    // Render browse mode: shows configured filter key (`f`) and remapped nav/close keys.
    let browse_screen = render_at(&mut app, 110, 22);
    assert!(
        browse_screen.contains("press f to filter"),
        "picker filter bar should show configured filter key `f`:\n{browse_screen}"
    );
    assert!(
        browse_screen.contains("f: Filter")
            && browse_screen.contains("s/w/")
            && browse_screen.contains("X/Esc: Close"),
        "picker footer should reflect remapped keys:\n{browse_screen}"
    );

    // Custom single-key navigation, paging, and jump work while browsing.
    app.handle_key(key(KeyCode::Char('s')));
    app.handle_key(key(KeyCode::PageDown));
    if let Some(ActiveModal::Picker(p)) = &app.modal {
        assert_eq!(p.selected, 11);
    } else {
        panic!("expected PickerModal");
    }
    app.handle_key(key(KeyCode::PageUp));
    if let Some(ActiveModal::Picker(p)) = &app.modal {
        assert_eq!(p.selected, 1);
    }
    app.handle_key(key(KeyCode::Char('b')));
    if let Some(ActiveModal::Picker(p)) = &app.modal {
        assert_eq!(p.selected, 24);
    }
    app.handle_key(key(KeyCode::Char('t')));
    if let Some(ActiveModal::Picker(p)) = &app.modal {
        assert_eq!(p.selected, 0);
    }

    // Activate explicit filter mode with configured Filter key (`f`), filter by detail (case-insensitive).
    app.handle_key(key(KeyCode::Char('f')));
    for ch in "TARGET-FEATURE".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    if let Some(ActiveModal::Picker(p)) = &app.modal {
        assert!(p.filter_active);
        assert_eq!(p.filtered, vec![17]);
    }

    // Zero-match filter renders empty hint and ignores Enter instead of closing or selecting hidden item.
    for ch in "zzz-nomatch".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    let empty_screen = render_at(&mut app, 110, 22);
    assert!(
        empty_screen.contains("No matching items"),
        "empty filter must show empty-match hint:\n{empty_screen}"
    );
    app.handle_key(key(KeyCode::Enter));
    assert!(
        matches!(app.modal, Some(ActiveModal::Picker(_))),
        "Enter on zero-match picker must be ignored and keep modal open"
    );

    // Esc clears filter and exits filter mode; remapped quit (`X`) then closes.
    app.handle_key(key(KeyCode::Esc));
    if let Some(ActiveModal::Picker(p)) = &app.modal {
        assert!(!p.filter_active);
        assert!(p.query.is_empty());
        assert_eq!(p.filtered.len(), 25);
    }
    // Filter again to match item 17 and verify mouse wheel + double-click submits exact filtered item.
    app.handle_key(key(KeyCode::Char('f')));
    for ch in "target-feature".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    let _ = render_at(&mut app, 110, 22);
    app.handle_mouse(mouse_scroll_down(50, 7));
    if let Some(ActiveModal::Picker(p)) = &app.modal {
        assert_eq!(p.selected, 0);
    }
    // Body starts at modal_y + 1 (border) + 2 (header): for height 22, pct_h = 12, modal_y = 5, body_y = 8.
    app.handle_mouse(mouse_click(50, 8));
    app.handle_mouse(mouse_click(50, 8));
    assert!(app.modal.is_none());
    assert_eq!(app.theme, Theme::from_preset(ThemePreset::HighContrast));

    // Ctrl+c remains non-remappable emergency exit even during active filter input.
    app.modal = Some(ActiveModal::Picker(PickerModal::new(
        " Switch Branch ",
        "Select a branch:",
        vec![PickerItem {
            label: "main".to_owned(),
            detail: String::new(),
            value: "main".to_owned(),
        }],
        PickerAction::SwitchBranch,
    )));
    app.handle_key(key(KeyCode::Char('f')));
    app.handle_key(ctrl('c'));
    assert!(app.should_quit);
}
