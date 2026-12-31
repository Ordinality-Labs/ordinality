//! Tests for TUI per-hunk conflict navigation and picker scoping.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::modal::{ActiveModal, PickerAction};
use ord_tui::model::{
    ResolveConflict, ResolveHunkInfo, ResolveListData, ResolveShowEntry, ResolveSideSummary,
};
use ord_tui::ui;

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord-nonexistent-for-unit-test"),
        PathBuf::from("/tmp/ord-tui-hunk-unit"),
        "5s".to_owned(),
    )
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn render_to_string(app: &App) -> String {
    let backend = TestBackend::new(120, 32);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal.draw(|frame| ui::draw(frame, app)).expect("draw");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn conflicts_hunk_navigation_and_per_hunk_vs_whole_file_pickers() {
    let mut app = App::new(dummy_client(), None);
    app.active_tab = Tab::Conflicts;
    app.conflicts = ResolveListData {
        schema: "pqvcs/resolve/v1".to_owned(),
        mode: "list".to_owned(),
        revision: "rev1".to_owned(),
        is_working_copy: true,
        conflicts: vec![ResolveConflict {
            path: "multi.rs".to_owned(),
            kind: "text".to_owned(),
            origin: Some("merge".to_owned()),
            multi_sided: false,
            modified_on_disk: true,
            hunk_count: Some(2),
            sides: vec![
                ResolveSideSummary {
                    role: "add".to_owned(),
                    label: "ours".to_owned(),
                    kind: "file".to_owned(),
                    detail: Some("100 bytes".to_owned()),
                },
                ResolveSideSummary {
                    role: "base".to_owned(),
                    label: "base".to_owned(),
                    kind: "file".to_owned(),
                    detail: Some("80 bytes".to_owned()),
                },
                ResolveSideSummary {
                    role: "add".to_owned(),
                    label: "theirs".to_owned(),
                    kind: "file".to_owned(),
                    detail: Some("120 bytes".to_owned()),
                },
            ],
        }],
    };
    app.conflict_preview = Some(ResolveShowEntry {
        path: "multi.rs".to_owned(),
        kind: "text".to_owned(),
        origin: Some("merge".to_owned()),
        multi_sided: false,
        modified_on_disk: true,
        hunk_count: Some(2),
        hunks: vec![
            ResolveHunkInfo {
                index: 1,
                kind: "merge".to_owned(),
                start_line: 2,
                end_line: 8,
                available_sides: vec!["ours".to_owned(), "base".to_owned(), "theirs".to_owned()],
            },
            ResolveHunkInfo {
                index: 2,
                kind: "merge".to_owned(),
                start_line: 12,
                end_line: 18,
                available_sides: vec!["ours".to_owned(), "theirs".to_owned()],
            },
        ],
        sides: vec![],
        preview: "<<<<<<< ours\na\n=======\nb\n>>>>>>> theirs\n".to_owned(),
    });
    app.conflict_hunk_selected = 0;

    // Navigate to hunk 2 with `n`, then back with `N`, then back to hunk 2 with `n`.
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.conflict_hunk_selected, 1);
    app.handle_key(key(KeyCode::Char('N')));
    assert_eq!(app.conflict_hunk_selected, 0);
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.conflict_hunk_selected, 1);

    // Render and confirm hunk list is shown in preview.
    let screen = render_to_string(&app);
    assert!(screen.contains("Hunks (n/N"));
    assert!(screen.contains("> Hunk 2 (lines 12-18)"));

    // `h` opens per-hunk picker for hunk 2 (with only its available sides).
    app.handle_key(key(KeyCode::Char('h')));
    match &app.modal {
        Some(ActiveModal::Picker(picker)) => {
            assert_eq!(
                picker.action,
                PickerAction::ResolveTakeSide {
                    path: "multi.rs".to_owned(),
                    hunk: Some(2),
                }
            );
            assert!(picker.title.contains("Hunk 2"));
            assert_eq!(picker.items.len(), 2);
        }
        other => panic!("expected per-hunk picker, got {other:?}"),
    }

    // Close picker and press `t` -> explicit whole-file picker (`hunk: None`).
    app.handle_key(key(KeyCode::Esc));
    app.handle_key(key(KeyCode::Char('t')));
    match &app.modal {
        Some(ActiveModal::Picker(picker)) => {
            assert_eq!(
                picker.action,
                PickerAction::ResolveTakeSide {
                    path: "multi.rs".to_owned(),
                    hunk: None,
                }
            );
            assert!(picker.title.contains("Whole File"));
        }
        other => panic!("expected whole-file picker, got {other:?}"),
    }
}
