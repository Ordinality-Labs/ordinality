//! Tests for mouse scrolling, click navigation, hit-testing, modal trapping,
//! runtime capture toggle, and `--no-mouse` CLI argument parsing in `ord-tui`.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use clap::Parser;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

use crate::common::process::dummy_client;
use crate::common::render::render_at as draw_screen;
use ord_tui::app::{App, PaneFocus, Tab};
use ord_tui::cli::Args;
use ord_tui::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, LoadingModal, PickerAction, PickerItem, PickerModal,
    PromptAction, TextPromptModal,
};
use ord_tui::model::{
    FileListData, OpEntry, OpLogData, RehearseExcluded, RehearsePlanData, RehearseWavePlan,
    ResolveConflict, ResolveListData, StatusChange, VerifyData,
};

fn mouse(kind: MouseEventKind, column: u16, row: u16) -> MouseEvent {
    MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    }
}

fn left_click(column: u16, row: u16) -> MouseEvent {
    mouse(MouseEventKind::Down(MouseButton::Left), column, row)
}

fn wheel_down(column: u16, row: u16) -> MouseEvent {
    mouse(MouseEventKind::ScrollDown, column, row)
}

fn wheel_up(column: u16, row: u16) -> MouseEvent {
    mouse(MouseEventKind::ScrollUp, column, row)
}

#[test]
fn cli_no_mouse_flag_parsing_and_help_output() {
    let default_args = Args::try_parse_from(["ord-tui"]).expect("parse default args");
    assert!(!default_args.no_mouse, "--no-mouse should default to false");

    let disabled_args =
        Args::try_parse_from(["ord-tui", "--no-mouse", "-C", "/tmp/repo"]).expect("parse args");
    assert!(disabled_args.no_mouse, "--no-mouse should set flag true");
    assert_eq!(disabled_args.repo, PathBuf::from("/tmp/repo"));

    let version_args =
        Args::try_parse_from(["ord-tui", "--no-mouse", "--version"]).expect("parse version args");
    assert!(version_args.no_mouse);
    assert!(version_args.version);

    // Binary --help documents --no-mouse and --no-mouse --version exits cleanly without a TTY.
    let bin = env!("CARGO_BIN_EXE_ord-tui");
    let help = Command::new(bin)
        .arg("--help")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run ord-tui --help");
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(
        stdout.contains("--no-mouse"),
        "expected --no-mouse in --help output:\n{stdout}"
    );

    let ver = Command::new(bin)
        .args(["--no-mouse", "--version"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run ord-tui --no-mouse --version");
    assert!(ver.status.success());
}

#[test]
fn clicking_every_header_tab_switches_accurately_at_compact_medium_and_wide_widths() {
    for &(width, use_compact) in &[(80u16, true), (110u16, false), (140u16, false)] {
        let mut app = App::new_offline(dummy_client(), None);
        let screen = draw_screen(&app, width, 24);
        let tab_rects = app.cached_tab_rects();
        assert_eq!(
            tab_rects.len(),
            Tab::ALL.len(),
            "all 11 tabs must have hit-test rects at width {width}"
        );

        let lines: Vec<&str> = screen.lines().collect();
        for (expected_tab, rect) in tab_rects {
            // Verify the rendered buffer at rect literally contains the expected tab title.
            let rendered_row: String = lines[usize::from(rect.y)]
                .chars()
                .skip(usize::from(rect.x))
                .take(usize::from(rect.width))
                .collect();
            let expected_label = if use_compact {
                expected_tab.compact_title()
            } else {
                expected_tab.title()
            };
            assert!(
                rendered_row.contains(expected_label),
                "width={width}: rect {rect:?} rendered {rendered_row:?}, expected {expected_label:?}"
            );

            // Click center of the tab rect and confirm active_tab switches.
            let click_x = rect.x + rect.width / 2;
            let click_y = rect.y;
            assert!(app.handle_mouse(left_click(click_x, click_y)));
            assert_eq!(
                app.active_tab, expected_tab,
                "clicking ({click_x}, {click_y}) at width {width} should select {expected_tab:?}"
            );
            // Re-draw so layout cache stays fresh for the next click.
            draw_screen(&app, width, 24);
        }
    }
}

#[test]
fn scrolled_list_row_click_maps_exact_filtered_index_and_triggers_debounced_fetch() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Blame;
    app.files = FileListData {
        files: (0..40).map(|i| format!("src/file_{i:02}.rs")).collect(),
        ..FileListData::default()
    };
    // Filter to only files containing "file_2" (file_20..file_29 => 10 items)
    // and then test with unfiltered 40 items to exercise scrolling past viewport height.
    app.tab_filters[Tab::Blame.index()].clear();
    app.blame_file_selected = 25;
    app.focused_pane = PaneFocus::Right;

    // Height 16 => body height = 16 - 3 - 3 = 10 => list inner height = 8 rows.
    draw_screen(&app, 100, 16);
    let offset = app.list_scroll_offset(Tab::Blame);
    assert!(
        offset > 0,
        "selecting item 25 in an 8-row list must scroll offset > 0, got {offset}"
    );

    // Body starts at y=3; list block top border is at y=3; first visible list row is y=4.
    // Click visible row 2 (0-based) => y = 6, inside left pane (x = 5).
    let clicked_row_y = 4 + 2;
    let expected_idx = offset + 2;
    assert!(app.handle_mouse(left_click(5, clicked_row_y)));
    assert_eq!(
        app.focused_pane,
        PaneFocus::Left,
        "clicking left list pane should focus left pane"
    );
    assert_eq!(
        app.blame_file_selected, expected_idx,
        "clicking visible row 2 with scroll offset {offset} must select index {expected_idx}"
    );
    assert!(
        app.is_blame_loading(),
        "clicking a new blame file row must schedule the debounced blame fetch"
    );

    // Verify filtered list click mapping as well.
    app.tab_filters[Tab::Blame.index()] = "file_3".to_owned(); // matches file_30..file_39 (10 items)
    app.blame_file_selected = 9;
    draw_screen(&app, 100, 16);
    let filtered_offset = app.list_scroll_offset(Tab::Blame);
    assert!(app.handle_mouse(left_click(5, 4)));
    assert_eq!(app.blame_file_selected, filtered_offset);
    assert_eq!(
        app.selected_blame_file(),
        Some(format!("src/file_{:02}.rs", 30 + filtered_offset).as_str())
    );
}

#[test]
fn scrolled_conflict_and_oplog_row_clicks_trigger_debounced_fetches() {
    // Conflicts tab
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Conflicts;
    app.conflicts = ResolveListData {
        conflicts: (0..25)
            .map(|i| ResolveConflict {
                path: format!("conflict_{i:02}.txt"),
                kind: "content".to_owned(),
                origin: None,
                hunk_count: Some(1),
                multi_sided: false,
                modified_on_disk: false,
                sides: vec![],
            })
            .collect(),
        ..ResolveListData::default()
    };
    app.conflict_selected = 18;
    draw_screen(&app, 100, 16);
    let offset = app.list_scroll_offset(Tab::Conflicts);
    assert!(offset > 0);
    assert!(app.handle_mouse(left_click(5, 4)));
    assert_eq!(app.conflict_selected, offset);
    assert!(app.is_conflict_preview_loading());

    // Oplog tab
    app.active_tab = Tab::Oplog;
    app.oplog = OpLogData {
        operations: (0..25)
            .map(|i| OpEntry {
                op_id: format!("op-{i:02}"),
                position: i as u64,
                op_type: "save".to_owned(),
                timestamp: "2026-01-01T00:00:00Z".to_owned(),
                signer: "dev".to_owned(),
                ..OpEntry::default()
            })
            .collect(),
    };
    app.oplog_selected = 20;
    draw_screen(&app, 100, 16);
    let op_offset = app.list_scroll_offset(Tab::Oplog);
    assert!(op_offset > 0);
    assert!(app.handle_mouse(left_click(5, 4)));
    assert_eq!(app.oplog_selected, op_offset);
    assert!(app.is_oplog_detail_loading());
}

#[test]
fn split_pane_wheel_routing_scrolls_hovered_pane_without_changing_focus() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Status;
    app.status.changes = (0..10)
        .map(|i| StatusChange {
            path: format!("f{i}.rs"),
            kind: "modified".to_owned(),
            line_endings: None,
        })
        .collect();
    app.focused_pane = PaneFocus::Left;
    draw_screen(&app, 100, 24);

    assert!(app.handle_mouse(wheel_down(70, 10)));
    assert_eq!(app.status_scroll, 0);

    // Populate a multi-line unified diff preview for f0.rs so the right-hand preview pane overflows
    // by 6 rows at height 24 (preview inner height = 12, rendered patch lines = 18).
    let mut patch =
        String::from("diff --ord a/f0.rs b/f0.rs\n--- a/f0.rs\n+++ b/f0.rs\n@@ -1,14 +1,14 @@\n");
    for i in 0..14 {
        patch.push_str(&format!("+let line_{i} = {i};\n"));
    }
    let status_data = app.status.clone();
    app.refresh_tab(Tab::Status);
    app.apply_worker_response(ord_tui::worker::WorkerResponse {
        id: 1,
        payload: ord_tui::worker::WorkerPayload::Status(Ok(status_data)),
    });
    assert!(app.flush_debounced());
    app.apply_worker_response(ord_tui::worker::WorkerResponse {
        id: 2,
        payload: ord_tui::worker::WorkerPayload::StatusPreview {
            path: "f0.rs".to_owned(),
            result: Ok(ord_tui::model::DiffData {
                from: None,
                to: "@".to_owned(),
                to_tree: None,
                files: vec![ord_tui::model::DiffFile {
                    path: "f0.rs".to_owned(),
                    change: "modified".to_owned(),
                    binary: false,
                    insertions: Some(17),
                    deletions: Some(0),
                    old_path: None,
                    patch: Some(patch),
                }],
                summary: ord_tui::model::DiffSummary {
                    files: 1,
                    insertions: 17,
                    deletions: 0,
                },
            }),
        },
    });
    draw_screen(&app, 100, 24);

    // Wheel down over right pane (x=70, y=10) scrolls status_scroll while keeping Left focus.
    assert!(app.handle_mouse(wheel_down(70, 10)));
    assert_eq!(app.status_scroll, 3);
    assert_eq!(app.focused_pane, PaneFocus::Left);

    // Wheel up over right pane scrolls back to 0.
    assert!(app.handle_mouse(wheel_up(70, 10)));
    assert_eq!(app.status_scroll, 0);
    assert_eq!(app.focused_pane, PaneFocus::Left);

    for _ in 0..4 {
        assert!(app.handle_mouse(wheel_down(70, 10)));
    }
    assert_eq!(app.status_scroll, 6);
    assert!(app.handle_mouse(wheel_up(70, 10)));
    assert_eq!(app.status_scroll, 3);

    // Click right pane focuses Right; wheel down over left pane steps list selection without losing Right focus.
    assert!(app.handle_mouse(left_click(70, 10)));
    assert_eq!(app.focused_pane, PaneFocus::Right);
    assert!(app.handle_mouse(wheel_down(10, 10)));
    assert_eq!(app.status_selected, 1);
    assert_eq!(app.focused_pane, PaneFocus::Right);

    // ProofAndWaves has two independent scrollable Paragraph panes.
    app.active_tab = Tab::ProofAndWaves;
    app.focused_pane = PaneFocus::Left;
    app.verify = Some(VerifyData {
        warnings: vec!["proof warning".to_owned(); 20],
        ..VerifyData::default()
    });
    app.rehearse = Some(RehearsePlanData {
        waves: Some(RehearseWavePlan {
            excluded: (0..20)
                .map(|index| RehearseExcluded {
                    index,
                    state: "skipped".to_owned(),
                    reason: None,
                })
                .collect(),
            ..RehearseWavePlan::default()
        }),
        ..RehearsePlanData::default()
    });
    draw_screen(&app, 100, 24);

    // Hover right pane (waves) -> scrolls waves_scroll, proof_scroll stays 0, focus stays Left.
    assert!(app.handle_mouse(wheel_down(75, 10)));
    assert_eq!(app.waves_scroll, 3);
    assert_eq!(app.proof_scroll, 0);
    assert_eq!(app.focused_pane, PaneFocus::Left);

    // Hover left pane (proof) -> scrolls proof_scroll, waves_scroll stays 3.
    assert!(app.handle_mouse(wheel_down(20, 10)));
    assert_eq!(app.proof_scroll, 3);
    assert_eq!(app.waves_scroll, 3);

    // Wheel up on both panes returns them to 0.
    assert!(app.handle_mouse(wheel_up(20, 10)));
    assert!(app.handle_mouse(wheel_up(75, 10)));
    assert_eq!(app.proof_scroll, 0);
    assert_eq!(app.waves_scroll, 0);
}

#[test]
fn single_click_selects_and_double_click_activates_list_item() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Status;
    app.status.changes = vec![
        StatusChange {
            path: "a.rs".to_owned(),
            kind: "modified".to_owned(),
            line_endings: None,
        },
        StatusChange {
            path: "b.rs".to_owned(),
            kind: "added".to_owned(),
            line_endings: None,
        },
    ];
    draw_screen(&app, 100, 24);

    // First click on row 1 (y=5) selects "b.rs" without navigating away from Status.
    assert!(app.handle_mouse(left_click(5, 5)));
    assert_eq!(app.active_tab, Tab::Status);
    assert_eq!(app.status_selected, 1);

    // Immediate second click on the same row activates it (opens Tab::Diff for b.rs).
    assert!(app.handle_mouse(left_click(5, 5)));
    assert_eq!(app.active_tab, Tab::Diff);
    assert!(
        app.diff_target_label.contains("b.rs"),
        "expected diff target for b.rs, got {:?}",
        app.diff_target_label
    );
}

#[test]
fn modal_and_help_overlays_trap_all_mouse_clicks_and_wheel_events() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Status;
    app.status.changes = vec![
        StatusChange {
            path: "a.rs".to_owned(),
            kind: "modified".to_owned(),
            line_endings: None,
        },
        StatusChange {
            path: "b.rs".to_owned(),
            kind: "modified".to_owned(),
            line_endings: None,
        },
    ];
    app.show_help = true;
    draw_screen(&app, 120, 28);

    // Clicking tab bar or scrolling while help is open must not change background state.
    let tab_rects = app.cached_tab_rects();
    let log_tab_rect = tab_rects
        .iter()
        .find(|(t, _)| *t == Tab::Log)
        .expect("Log tab rect")
        .1;
    assert!(!app.handle_mouse(left_click(log_tab_rect.x + 1, log_tab_rect.y)));
    assert!(!app.handle_mouse(wheel_down(10, 10)));
    assert!(!app.handle_mouse(wheel_down(90, 10)));
    assert_eq!(app.active_tab, Tab::Status);
    assert_eq!(app.status_selected, 0);
    assert_eq!(app.status_scroll, 0);
    app.show_help = false;

    // ConfirmModal: wheel scrolls preview, clicks outside do not touch background.
    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: " Confirm ".to_owned(),
        header: "Dry-run preview".to_owned(),
        lines: (0..20).map(|i| format!("line {i}")).collect(),
        confirm_prompt: "y/n".to_owned(),
        scroll: 0,
        action: ConfirmAction::Undo,
    }));
    draw_screen(&app, 120, 28);

    assert!(!app.handle_mouse(left_click(log_tab_rect.x + 1, log_tab_rect.y)));
    assert_eq!(app.active_tab, Tab::Status);
    assert!(app.handle_mouse(wheel_down(60, 14)));
    match &app.modal {
        Some(ActiveModal::Confirm(c)) => assert_eq!(c.scroll, 3),
        other => panic!("expected ConfirmModal, got {other:?}"),
    }
    assert!(app.handle_mouse(wheel_up(60, 14)));
    match &app.modal {
        Some(ActiveModal::Confirm(c)) => assert_eq!(c.scroll, 0),
        other => panic!("expected ConfirmModal, got {other:?}"),
    }
    assert_eq!(app.status_scroll, 0);

    // PickerModal: wheel steps rows, scrolled row click maps exact item, outside click trapped.
    app.modal = Some(ActiveModal::Picker(
        PickerModal::new(
            " Pick Branch ",
            "Choose a branch",
            (0..20)
                .map(|i| PickerItem {
                    label: format!("branch-{i:02}"),
                    detail: String::new(),
                    value: format!("branch-{i:02}"),
                })
                .collect(),
            PickerAction::SwitchBranch,
        )
        .with_selected(15),
    ));
    draw_screen(&app, 100, 24);

    // Click outside modal on tab bar must be trapped.
    assert!(!app.handle_mouse(left_click(log_tab_rect.x + 1, log_tab_rect.y)));
    assert_eq!(app.active_tab, Tab::Status);

    // Wheel down/up steps picker selection.
    assert!(app.handle_mouse(wheel_down(50, 12)));
    match &app.modal {
        Some(ActiveModal::Picker(p)) => assert_eq!(p.selected, 16),
        other => panic!("expected PickerModal, got {other:?}"),
    }
    assert!(app.handle_mouse(wheel_up(50, 12)));
    match &app.modal {
        Some(ActiveModal::Picker(p)) => assert_eq!(p.selected, 15),
        other => panic!("expected PickerModal, got {other:?}"),
    }

    // Re-draw so picker list scroll offset is persisted, then click the first visible picker row.
    // At 100x24, centered_rect(70, 55) starts at y=5 (22% of 24 = 5), block border +1 => inner.y=6,
    // subtitle height 2 => picker list starts at y=8.
    draw_screen(&app, 100, 24);
    assert!(app.handle_mouse(left_click(50, 8)));
    match &app.modal {
        Some(ActiveModal::Picker(p)) => {
            assert!(
                p.selected > 0 && p.selected < 15,
                "clicking first visible row of scrolled picker must select scrolled offset index, got {}",
                p.selected
            );
        }
        other => panic!("expected PickerModal after single click, got {other:?}"),
    }

    // TextPromptModal and LoadingModal trap all mouse events.
    app.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
        " Prompt ",
        "Enter message",
        "hello",
        "Enter/Esc",
        PromptAction::Save,
        false,
    )));
    draw_screen(&app, 100, 24);
    assert!(!app.handle_mouse(left_click(log_tab_rect.x + 1, log_tab_rect.y)));
    assert!(!app.handle_mouse(wheel_down(50, 12)));
    assert_eq!(app.active_tab, Tab::Status);

    app.modal = Some(ActiveModal::Loading(LoadingModal {
        title: " Loading ".to_owned(),
        message: "Working...".to_owned(),
        request_id: 1,
        cancel_slot: None,
    }));
    draw_screen(&app, 100, 24);
    assert!(!app.handle_mouse(left_click(log_tab_rect.x + 1, log_tab_rect.y)));
    assert!(!app.handle_mouse(wheel_down(50, 12)));
    assert_eq!(app.active_tab, Tab::Status);
}

#[test]
fn runtime_mouse_toggle_and_idle_move_drag_filtering() {
    let mut app = App::new_offline(dummy_client(), None);
    assert!(app.mouse_capture_enabled());

    // Toggle off via Alt+m
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::ALT));
    assert!(!app.mouse_capture_enabled());
    let banner = app.banner.as_ref().expect("status banner after toggle off");
    assert!(!banner.is_error);
    assert!(banner.message.contains("OFF"));

    // Toggle back on via F2
    app.handle_key(KeyEvent::new(KeyCode::F(2), KeyModifiers::NONE));
    assert!(app.mouse_capture_enabled());
    let banner = app.banner.as_ref().expect("status banner after toggle on");
    assert!(!banner.is_error);
    assert!(banner.message.contains("ON"));

    // Plain `m` on Tab::Conflicts does NOT toggle mouse capture (preserves existing binding).
    app.active_tab = Tab::Conflicts;
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
    assert!(
        app.mouse_capture_enabled(),
        "plain `m` on Tab::Conflicts must not toggle mouse capture"
    );

    // Idle Moved and Drag events are ignored and return false.
    draw_screen(&app, 100, 24);
    assert!(!app.handle_mouse(mouse(MouseEventKind::Moved, 10, 10)));
    assert!(!app.handle_mouse(mouse(MouseEventKind::Drag(MouseButton::Left), 10, 10)));

    // Help modal documents mouse controls and toggle.
    app.show_help = true;
    let help_screen = draw_screen(&app, 120, 32);
    assert!(
        help_screen.contains("--no-mouse") && help_screen.contains("Alt+m"),
        "expected mouse capture toggle in help overlay:\n{help_screen}"
    );
}
