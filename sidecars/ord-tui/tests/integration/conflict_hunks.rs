//! Tests for TUI per-hunk conflict navigation and picker scoping.

use crossterm::event::KeyCode;
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use crate::common::input::key;
use crate::common::process::dummy_client;
use crate::common::render::render_to_string;
use ord_tui::app::{App, PaneFocus, Tab};
use ord_tui::modal::{ActiveModal, PickerAction};
use ord_tui::model::{
    ResolveConflict, ResolveHunkInfo, ResolveListData, ResolveShowData, ResolveShowEntry,
    ResolveSideSummary,
};
use ord_tui::ui;
use ord_tui::worker::{WorkerPayload, WorkerResponse};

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

fn draw_screen(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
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

fn sample_multi_hunk_entry(path: &str, preview: String, hunk_count: usize) -> ResolveShowEntry {
    let hunks = (1..=hunk_count)
        .map(|i| ResolveHunkInfo {
            index: i,
            kind: "merge".to_owned(),
            start_line: i * 10,
            end_line: i * 10 + 5,
            available_sides: vec!["ours".to_owned(), "theirs".to_owned()],
        })
        .collect();
    ResolveShowEntry {
        path: path.to_owned(),
        kind: "text".to_owned(),
        origin: Some("merge".to_owned()),
        multi_sided: false,
        modified_on_disk: true,
        hunk_count: Some(hunk_count),
        hunks,
        sides: vec![
            ResolveSideSummary {
                role: "add".to_owned(),
                label: "ours".to_owned(),
                kind: "file".to_owned(),
                detail: Some("100 bytes".to_owned()),
            },
            ResolveSideSummary {
                role: "add".to_owned(),
                label: "theirs".to_owned(),
                kind: "file".to_owned(),
                detail: Some("120 bytes".to_owned()),
            },
        ],
        preview,
    }
}

#[test]
fn conflict_hunk_nav_synchronizes_wrapped_rows_inline_highlight_and_block_jumps() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Conflicts;
    app.focused_pane = PaneFocus::Right;
    app.wrap_code = true;
    let long_filler = "wrapped_context_token ".repeat(14);
    let preview = format!(
        "fn preamble() {{\n{long_filler}\n<<<<<<< Conflict One\n+ours_one\n=======\n+theirs_one\n>>>>>>> End One\n{long_filler}\n%%%%%%% Conflict Two\n-old_two\n+new_two\n>>>>>>> End Two\n}}\n"
    );
    app.conflicts = ResolveListData {
        conflicts: vec![ResolveConflict {
            path: "src/wrapped.rs".to_owned(),
            kind: "text".to_owned(),
            origin: Some("merge".to_owned()),
            multi_sided: false,
            modified_on_disk: true,
            hunk_count: Some(2),
            sides: Vec::new(),
        }],
        ..ResolveListData::default()
    };
    app.conflict_preview = Some(sample_multi_hunk_entry("src/wrapped.rs", preview, 2));
    app.conflict_hunk_selected = 0;

    // Draw once in a narrow terminal so right_pane inner width is cached and lines wrap.
    let _ = draw_screen(&app, 76, 18);

    // Step to hunk 2 with `n`: updates conflict_hunk_selected and scrolls to wrapped visual row.
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.conflict_hunk_selected, 1);
    let hunk2_row = app.conflict_scroll;
    // Logical line index of block 2 would be 16 (header) + 8 = 24; wrapped rows must be strictly larger.
    assert!(
        hunk2_row > 24,
        "expected wrapped visual row offset > 24 in narrow terminal, got {hunk2_row}"
    );
    let screen_hunk2 = draw_screen(&app, 76, 18);
    assert!(
        screen_hunk2.contains("> %%%%%%% Conflict Two"),
        "active inline conflict block must have `> ` marker prefix:\n{screen_hunk2}"
    );

    // Step back to hunk 1 with `N`.
    app.handle_key(key(KeyCode::Char('N')));
    assert_eq!(app.conflict_hunk_selected, 0);
    let hunk1_row = app.conflict_scroll;
    assert!(
        hunk1_row > 18 && hunk1_row < hunk2_row,
        "expected hunk 1 wrapped row between 18 and {hunk2_row}, got {hunk1_row}"
    );
    let screen_hunk1 = draw_screen(&app, 76, 18);
    assert!(
        screen_hunk1.contains("> <<<<<<< Conflict One"),
        "hunk 1 inline conflict block must be highlighted after `N`:\n{screen_hunk1}"
    );

    // Pressing `}` and `{` must update conflict_hunk_selected and land on the exact same wrapped rows.
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.conflict_hunk_selected, 1);
    assert_eq!(app.conflict_scroll, hunk2_row);

    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.conflict_hunk_selected, 0);
    assert_eq!(app.conflict_scroll, hunk1_row);

    // Pressing `}` then `h` opens the picker for hunk 2.
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.conflict_hunk_selected, 1);
    app.handle_key(key(KeyCode::Char('h')));
    match &app.modal {
        Some(ActiveModal::Picker(picker)) => {
            assert_eq!(
                picker.action,
                PickerAction::ResolveTakeSide {
                    path: "src/wrapped.rs".to_owned(),
                    hunk: Some(2),
                }
            );
        }
        other => panic!("expected hunk 2 picker, got {other:?}"),
    }
}

#[test]
fn conflict_hunk_nav_handles_truncated_preview_without_panicking() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Conflicts;
    // 3 hunks in metadata, but only 1 inline conflict block in truncated preview.
    let preview = "<<<<<<< Only Block\na\n=======\nb\n>>>>>>> End\n".to_owned();
    app.conflict_preview = Some(sample_multi_hunk_entry("src/trunc.rs", preview, 3));
    app.conflict_hunk_selected = 0;

    let _ = draw_screen(&app, 80, 20);

    // Step through all 3 hunks with `n` and `}` without panicking.
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.conflict_hunk_selected, 1);
    let clamped_scroll = app.conflict_scroll;
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.conflict_hunk_selected, 2);
    assert_eq!(app.conflict_scroll, clamped_scroll);

    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.conflict_hunk_selected, 1);
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.conflict_hunk_selected, 2);

    // Rendering with selected hunk beyond inline block count must not panic.
    let _ = draw_screen(&app, 80, 20);
}

#[test]
fn conflict_hunk_selected_resets_on_file_switch_filter_and_conflict_show_path_change() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Conflicts;
    app.focused_pane = PaneFocus::Left;
    app.conflicts = ResolveListData {
        conflicts: vec![
            ResolveConflict {
                path: "src/alpha.rs".to_owned(),
                kind: "text".to_owned(),
                origin: Some("merge".to_owned()),
                multi_sided: false,
                modified_on_disk: false,
                hunk_count: Some(3),
                sides: Vec::new(),
            },
            ResolveConflict {
                path: "src/beta.rs".to_owned(),
                kind: "text".to_owned(),
                origin: Some("merge".to_owned()),
                multi_sided: false,
                modified_on_disk: false,
                hunk_count: Some(3),
                sides: Vec::new(),
            },
        ],
        ..ResolveListData::default()
    };
    let preview =
        "<<<<<<< A\nx\n>>>>>>> A\n<<<<<<< B\ny\n>>>>>>> B\n<<<<<<< C\nz\n>>>>>>> C\n".to_owned();
    app.conflict_preview = Some(sample_multi_hunk_entry("src/alpha.rs", preview.clone(), 3));

    // Select hunk 3 in alpha.rs.
    app.handle_key(key(KeyCode::Char('n')));
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.conflict_hunk_selected, 2);

    // 1. Moving to beta.rs via list navigation resets conflict_hunk_selected and conflict_scroll.
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.conflict_selected, 1);
    assert_eq!(app.conflict_hunk_selected, 0);
    assert_eq!(app.conflict_scroll, 0);

    // 2. Changing filter resets conflict_hunk_selected to 0.
    app.conflict_hunk_selected = 2;
    app.handle_key(key(KeyCode::Char('/')));
    app.handle_key(key(KeyCode::Char('a')));
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.conflict_hunk_selected, 0);
    assert_eq!(app.conflict_scroll, 0);

    // 3. WorkerPayload::ConflictShow loading a different file path resets conflict_hunk_selected.
    // On a fresh offline App, the first Enter allocates preview request ID 1.
    app.conflict_hunk_selected = 2;
    app.handle_key(key(KeyCode::Enter));
    app.apply_worker_response(WorkerResponse {
        id: 1,
        payload: WorkerPayload::ConflictShow(Ok(ResolveShowData {
            conflicts: vec![sample_multi_hunk_entry("src/beta.rs", preview.clone(), 3)],
            ..ResolveShowData::default()
        })),
    });
    assert_eq!(
        app.conflict_preview.as_ref().map(|e| e.path.as_str()),
        Some("src/beta.rs")
    );
    assert_eq!(app.conflict_hunk_selected, 0);

    // 4. Reloading the same file path preserves/clamps conflict_hunk_selected instead of resetting.
    app.conflict_hunk_selected = 2;
    app.handle_key(key(KeyCode::Enter));
    app.apply_worker_response(WorkerResponse {
        id: 2,
        payload: WorkerPayload::ConflictShow(Ok(ResolveShowData {
            conflicts: vec![sample_multi_hunk_entry("src/beta.rs", preview, 2)],
            ..ResolveShowData::default()
        })),
    });
    assert_eq!(app.conflict_hunk_selected, 1);
}
