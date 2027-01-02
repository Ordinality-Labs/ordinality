//! Integration tests for render-cached wrapped visual row scroll bounds across
//! detail panes and wrapped code panes (`Tab::Diff`, `Tab::Blame`).

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;

use ord_tui::app::{App, PaneFocus, Tab};
use ord_tui::client::OrdClient;
use ord_tui::modal::{ActiveModal, ConfirmAction, ConfirmModal};
use ord_tui::model::{
    AgentFileChange, AgentShowData, BlameData, BlameLine, DiffData, DiffFile, LogData, LogRevision,
    OpCreatedRevision, OpEntry, OpShowData, RehearseCandidate, RehearsePlanData,
    RehearseWavePlacement, RehearseWavePlan, RehearseWaveRow, ResolveShowEntry, StatusData,
    VerifyData, WatchEvent, WatchEventFile,
};
use ord_tui::model_remote::PrViewData;
use ord_tui::ui;
use ord_tui::worker::{WorkerPayload, WorkerResponse};

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord-nonexistent-for-wrapped-scroll-test"),
        PathBuf::from("/tmp/ord-tui-wrapped-scroll"),
        "5s".to_owned(),
    )
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn wheel_down(column: u16, row: u16) -> MouseEvent {
    MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    }
}

fn draw_buffer(app: &App, width: u16, height: u16) -> Buffer {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    terminal.backend().buffer().clone()
}

fn buffer_to_string(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn long_wrapped_text(prefix: &str, marker: &str) -> String {
    let filler = "segment ".repeat(36);
    format!("{prefix} {filler}{marker}")
}

#[test]
fn wrapped_detail_pane_shows_scrollbar_and_reaches_final_row_across_all_scroll_inputs() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Status;
    app.focused_pane = PaneFocus::Right;
    // Only 1 warning => 7 logical lines total (fits in 8-row viewport at height 16),
    // but wraps into many visual rows at width 56.
    app.status.warnings = vec![long_wrapped_text("long-warning", "FINAL_TAIL_MARKER")];

    let initial_buf = draw_buffer(&app, 56, 16);
    // Detail pane right border is at x = 55, inner rows y = 4..12.
    let thumbs: Vec<u16> = (4..12)
        .filter(|&y| initial_buf[(55, y)].symbol() == "█")
        .collect();
    assert!(
        !thumbs.is_empty(),
        "wrapped detail pane whose logical lines fit viewport must still render a vertical scrollbar"
    );
    assert!(
        !buffer_to_string(&initial_buf).contains("FINAL_TAIL_MARKER"),
        "tail marker should start below the initial viewport before scrolling"
    );

    // `G` reaches the final wrapped row.
    app.handle_key(key(KeyCode::Char('G')));
    let max_scroll = app.status_scroll;
    assert!(
        max_scroll > 0,
        "expected positive wrapped max_scroll after draw, got {max_scroll}"
    );
    let bottom_buf = draw_buffer(&app, 56, 16);
    assert!(
        buffer_to_string(&bottom_buf).contains("FINAL_TAIL_MARKER"),
        "pressing G must reveal the final wrapped row"
    );
    assert_eq!(
        bottom_buf[(55, 10)].symbol(),
        "█",
        "scrollbar thumb must reach the bottom track row above the end arrow at max_scroll"
    );
    assert_eq!(
        bottom_buf[(55, 11)].symbol(),
        "▼",
        "scrollbar end arrow should render at the bottom border row"
    );

    // `j` steps all the way to max_scroll.
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.status_scroll, 0);
    for _ in 0..(max_scroll + 5) {
        app.handle_key(key(KeyCode::Char('j')));
    }
    assert_eq!(app.status_scroll, max_scroll);

    // `Ctrl+d` reaches max_scroll.
    app.handle_key(key(KeyCode::Char('g')));
    for _ in 0..10 {
        app.handle_key(ctrl('d'));
    }
    assert_eq!(app.status_scroll, max_scroll);

    // `PageDown` reaches max_scroll even when focused on the left list pane.
    app.handle_key(key(KeyCode::Char('g')));
    app.focused_pane = PaneFocus::Left;
    for _ in 0..5 {
        app.handle_key(key(KeyCode::PageDown));
    }
    assert_eq!(app.status_scroll, max_scroll);

    // Mouse wheel over the right pane reaches max_scroll.
    app.focused_pane = PaneFocus::Right;
    app.handle_key(key(KeyCode::Char('g')));
    for _ in 0..20 {
        assert!(app.handle_mouse(wheel_down(45, 7)));
    }
    assert_eq!(app.status_scroll, max_scroll);
    assert!(buffer_to_string(&draw_buffer(&app, 56, 16)).contains("FINAL_TAIL_MARKER"));
}

#[test]
fn wrapped_scroll_reaches_bottom_across_all_ten_tabs_in_narrow_terminal() {
    let width = 56u16;
    let height = 16u16;

    // 1. Status
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Status;
        app.focused_pane = PaneFocus::Right;
        app.status.warnings = vec![long_wrapped_text("status", "TAIL_STATUS")];
        let _ = draw_buffer(&app, width, height);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.status_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_STATUS"));
    }

    // 2. Log
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Log;
        app.focused_pane = PaneFocus::Right;
        app.log = LogData {
            revisions: vec![LogRevision {
                change_id: "chg00001".to_owned(),
                revision: "rev00001".to_owned(),
                parents: Vec::new(),
                effective_parents: Vec::new(),
                time: 0,
                timestamp: "2026-01-01T00:00:00Z".to_owned(),
                signer: "alice".to_owned(),
                agent_run: None,
                tag: None,
                description: long_wrapped_text("commit message", "TAIL_LOG"),
                working_copy: true,
                has_conflict: false,
                branches: Vec::new(),
                remotes: Vec::new(),
                tags: Vec::new(),
            }],
            ..LogData::default()
        };
        let _ = draw_buffer(&app, width, height);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.log_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_LOG"));
    }

    // 3. Diff (wrap_code = true)
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Diff;
        app.focused_pane = PaneFocus::Right;
        app.wrap_code = true;
        app.diff = DiffData {
            files: vec![DiffFile {
                path: "src/lib.rs".to_owned(),
                change: "M".to_owned(),
                binary: false,
                insertions: Some(1),
                deletions: Some(0),
                old_path: None,
                patch: Some(format!(
                    "@@ -1,1 +1,2 @@\n+{}",
                    long_wrapped_text("let value =", "TAIL_DIFF")
                )),
            }],
            ..DiffData::default()
        };
        let _ = draw_buffer(&app, width, height);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.diff_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_DIFF"));
    }

    // 4. Blame (wrap_code = true)
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Blame;
        app.focused_pane = PaneFocus::Right;
        app.wrap_code = true;
        app.blame = BlameData {
            revision: "rev00001".to_owned(),
            path: "src/lib.rs".to_owned(),
            lines: vec![BlameLine {
                line_number: 1,
                change_id: "chg00001".to_owned(),
                revision: "rev00001".to_owned(),
                timestamp: "2026-01-01".to_owned(),
                signer: "alice".to_owned(),
                provenance: None,
                origin_path: None,
                content: long_wrapped_text("fn blame_target()", "TAIL_BLAME"),
            }],
        };
        let _ = draw_buffer(&app, width, height);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.blame_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_BLAME"));
    }

    // 5. Conflicts (wrap_code = true)
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Conflicts;
        app.focused_pane = PaneFocus::Right;
        app.wrap_code = true;
        app.conflict_preview = Some(ResolveShowEntry {
            path: "src/conflict.rs".to_owned(),
            kind: "content".to_owned(),
            origin: None,
            multi_sided: false,
            modified_on_disk: false,
            hunk_count: Some(1),
            sides: Vec::new(),
            hunks: Vec::new(),
            preview: long_wrapped_text("<<<<<<< ours", "TAIL_CONFLICT"),
        });
        let _ = draw_buffer(&app, width, height);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.conflict_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_CONFLICT"));
    }

    // 6. Agents
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Agents;
        app.focused_pane = PaneFocus::Right;
        app.agent_detail = Some(AgentShowData {
            run_id: "run-1234567890".to_owned(),
            status: "completed".to_owned(),
            started_at: "2026-01-01T00:00:00Z".to_owned(),
            changes: vec![AgentFileChange {
                path: long_wrapped_text("src/deep/path", "TAIL_AGENT"),
                action: "M".to_owned(),
                added_lines: Some(5),
                removed_lines: Some(1),
                binary: false,
            }],
            ..AgentShowData::default()
        });
        let _ = draw_buffer(&app, width, height);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.agent_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_AGENT"));
    }

    // 7. Proof/Waves (both Left and Right panes)
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::ProofAndWaves;
        app.verify = Some(VerifyData {
            operations: 4,
            objects: 12,
            warnings: vec![long_wrapped_text("verify warning", "TAIL_PROOF")],
            ..VerifyData::default()
        });
        app.rehearse = Some(RehearsePlanData {
            stage: "ready".to_owned(),
            complete: true,
            candidates: vec![RehearseCandidate {
                index: 0,
                source: "branch".to_owned(),
                name: "feat/a".to_owned(),
                head: None,
                availability: "available".to_owned(),
                state: "ready".to_owned(),
                reason: None,
            }],
            waves: Some(RehearseWavePlan {
                waves: vec![RehearseWaveRow {
                    wave: 1,
                    members: vec![RehearseWavePlacement {
                        index: 0,
                        explanation: long_wrapped_text("wave explanation", "TAIL_WAVES"),
                    }],
                    verified: true,
                }],
                ..RehearseWavePlan::default()
            }),
            ..RehearsePlanData::default()
        });

        let _ = draw_buffer(&app, width, height);
        app.focused_pane = PaneFocus::Left;
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.proof_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_PROOF"));

        app.focused_pane = PaneFocus::Right;
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.waves_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_WAVES"));
    }

    // 8. Pull Requests
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::PullRequests;
        app.focused_pane = PaneFocus::Right;
        app.pr_list.requests.push(ord_tui::model_remote::PrSummary {
            number: 99,
            title: "Wrapped PR".to_owned(),
            state: "OPEN".to_owned(),
            author: "alice".to_owned(),
            head_ref: "feat/wrap".to_owned(),
            base_ref: "main".to_owned(),
            ..ord_tui::model_remote::PrSummary::default()
        });
        app.pr_detail = Some(PrViewData {
            number: 99,
            title: "Wrapped PR".to_owned(),
            state: "OPEN".to_owned(),
            author: "alice".to_owned(),
            head_ref: "feat/wrap".to_owned(),
            base_ref: "main".to_owned(),
            body: long_wrapped_text("PR body details", "TAIL_PR"),
            ..PrViewData::default()
        });
        let _ = draw_buffer(&app, width, height);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.pr_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_PR"));
    }

    // 9. Workspaces
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Workspaces;
        app.focused_pane = PaneFocus::Right;
        app.watch_events.push_back(WatchEvent {
            event: "update".to_owned(),
            run_id: "run-1".to_owned(),
            workspace: "ws-main".to_owned(),
            status: "running".to_owned(),
            files: vec![WatchEventFile {
                path: long_wrapped_text("src/watched", "TAIL_WORKSPACE"),
                action: "M".to_owned(),
                ..WatchEventFile::default()
            }],
            ..WatchEvent::default()
        });
        let _ = draw_buffer(&app, width, height);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.watch_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_WORKSPACE"));
    }

    // 10. Oplog
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Oplog;
        app.focused_pane = PaneFocus::Right;
        app.oplog_detail = Some(OpShowData {
            entry: OpEntry {
                op_id: "op-0001".to_owned(),
                op_type: "commit".to_owned(),
                signer: "alice".to_owned(),
                timestamp: "2026-01-01T00:00:00Z".to_owned(),
                ..OpEntry::default()
            },
            created_revisions: vec![OpCreatedRevision {
                change_id: "chg00001".to_owned(),
                revision: "rev00001".to_owned(),
                description: long_wrapped_text("oplog revision", "TAIL_OPLOG"),
            }],
            ..OpShowData::default()
        });
        let _ = draw_buffer(&app, width, height);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.oplog_scroll > 0);
        assert!(buffer_to_string(&draw_buffer(&app, width, height)).contains("TAIL_OPLOG"));
    }
}

#[test]
fn toggling_wrap_code_restores_logical_clamping_and_horizontal_panning() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Diff;
    app.focused_pane = PaneFocus::Right;
    app.wrap_code = true;
    app.diff = DiffData {
        files: vec![DiffFile {
            path: "src/long.rs".to_owned(),
            change: "M".to_owned(),
            binary: false,
            insertions: Some(1),
            deletions: Some(0),
            old_path: None,
            patch: Some(format!(
                "@@ -1,1 +1,2 @@\n+{}",
                long_wrapped_text("const LONG_LINE: &str =", "DIFF_END")
            )),
        }],
        ..DiffData::default()
    };

    // Wrapped mode: 2 logical lines wrap into many visual rows.
    let wrapped_buf = draw_buffer(&app, 56, 16);
    assert!(
        (4..12).any(|y| wrapped_buf[(55, y)].symbol() == "█"),
        "expected vertical scrollbar when wrap_code = true"
    );
    app.handle_key(key(KeyCode::Char('G')));
    assert!(app.diff_scroll > 0);
    assert!(buffer_to_string(&draw_buffer(&app, 56, 16)).contains("DIFF_END"));

    // Toggle wrap off via `W`: clears cached bounds and restores logical clamping + hscroll.
    app.handle_key(key(KeyCode::Char('W')));
    assert!(!app.wrap_code);
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(
        app.diff_scroll, 0,
        "logical line count (2) fits viewport so unwrapped max_scroll must be 0"
    );

    let unwrapped_buf = draw_buffer(&app, 56, 16);
    assert!(
        (4..12).all(|y| unwrapped_buf[(55, y)].symbol() == "│"),
        "expected no vertical scrollbar when unwrapped logical lines fit viewport"
    );

    // Horizontal panning works again when wrap_code is false.
    app.handle_key(key(KeyCode::Char('l')));
    assert!(app.diff_hscroll > 0);
}

#[test]
fn terminal_resize_updates_cached_bounds_without_blank_overscroll() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Status;
    app.focused_pane = PaneFocus::Right;
    app.status.warnings = (0..3)
        .map(|i| long_wrapped_text(&format!("warn-{i}"), &format!("END_{i}")))
        .collect();

    // Narrow terminal: scroll to bottom.
    let _ = draw_buffer(&app, 52, 16);
    app.handle_key(key(KeyCode::Char('G')));
    let narrow_max = app.status_scroll;
    assert!(narrow_max > 10);
    assert!(buffer_to_string(&draw_buffer(&app, 52, 16)).contains("END_2"));

    // Widen terminal: render clamps oversized scroll so END_2 stays visible with no blank overscroll.
    let wide_buf = draw_buffer(&app, 140, 16);
    assert!(
        buffer_to_string(&wide_buf).contains("END_2"),
        "widening terminal must keep bottom wrapped line visible without blank overscroll"
    );
    app.handle_key(key(KeyCode::Char('G')));
    let wide_max = app.status_scroll;
    assert!(
        wide_max < narrow_max,
        "widening terminal should reduce cached max_scroll ({wide_max} < {narrow_max})"
    );

    // Shrink back to narrow: cached max_scroll expands again.
    let _ = draw_buffer(&app, 52, 16);
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.status_scroll, narrow_max);
    assert!(buffer_to_string(&draw_buffer(&app, 52, 16)).contains("END_2"));
}

#[test]
fn state_transitions_clear_cached_pane_bounds() {
    // 1. Tab switch clears cached bounds from the previous tab.
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Status;
        app.focused_pane = PaneFocus::Right;
        app.status.warnings = vec![long_wrapped_text("status", "TAIL")];
        let _ = draw_buffer(&app, 52, 16);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.status_scroll > 0);

        // Switch to Log (empty, 1 logical line) without redrawing yet.
        app.select_tab(Tab::Log);
        app.focused_pane = PaneFocus::Right;
        app.handle_key(key(KeyCode::Char('G')));
        assert_eq!(
            app.log_scroll, 0,
            "stale Status cached max_scroll must not leak after tab switch"
        );
    }

    // 2. List selection change clears cached bounds from the previous item.
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Log;
        app.focused_pane = PaneFocus::Right;
        app.log = LogData {
            revisions: vec![
                LogRevision {
                    change_id: "chg00001".to_owned(),
                    revision: "rev00001".to_owned(),
                    parents: Vec::new(),
                    effective_parents: Vec::new(),
                    time: 0,
                    timestamp: "2026-01-01T00:00:00Z".to_owned(),
                    signer: "alice".to_owned(),
                    agent_run: None,
                    tag: None,
                    description: long_wrapped_text("long", "TAIL"),
                    working_copy: true,
                    has_conflict: false,
                    branches: Vec::new(),
                    remotes: Vec::new(),
                    tags: Vec::new(),
                },
                LogRevision {
                    change_id: "chg00002".to_owned(),
                    revision: "rev00002".to_owned(),
                    parents: Vec::new(),
                    effective_parents: Vec::new(),
                    time: 0,
                    timestamp: "2026-01-01T00:00:00Z".to_owned(),
                    signer: "alice".to_owned(),
                    agent_run: None,
                    tag: None,
                    description: "short".to_owned(),
                    working_copy: false,
                    has_conflict: false,
                    branches: Vec::new(),
                    remotes: Vec::new(),
                    tags: Vec::new(),
                },
            ],
            ..LogData::default()
        };
        let _ = draw_buffer(&app, 52, 16);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.log_scroll > 0);

        // Move list selection to the short revision without redrawing yet.
        app.focused_pane = PaneFocus::Left;
        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.log_selected, 1);
        app.focused_pane = PaneFocus::Right;
        app.handle_key(key(KeyCode::Char('G')));
        assert_eq!(
            app.log_scroll, 0,
            "stale cached max_scroll must not leak after list selection change"
        );
    }

    // 3. Worker payload update clears cached bounds.
    {
        let mut app = App::new_offline(dummy_client(), None);
        app.active_tab = Tab::Status;
        app.focused_pane = PaneFocus::Right;
        app.status.warnings = vec![long_wrapped_text("status", "TAIL")];
        let _ = draw_buffer(&app, 52, 16);
        app.handle_key(key(KeyCode::Char('G')));
        assert!(app.status_scroll > 0);

        // Apply a worker response replacing status with empty warnings.
        // First dispatch on a fresh offline App allocates request ID 1.
        app.refresh_tab(Tab::Status);
        app.apply_worker_response(WorkerResponse {
            id: 1,
            payload: WorkerPayload::Status(Ok(StatusData::default())),
        });
        app.handle_key(key(KeyCode::Char('G')));
        assert_eq!(
            app.status_scroll, 0,
            "stale cached max_scroll must not leak after worker payload update"
        );
    }
}

#[test]
fn confirm_modal_clamps_to_wrapped_visual_rows_and_stops_at_zero_for_short_previews() {
    // 1. Long wrapped preview: only 3 logical lines, but wraps across many visual rows.
    let mut app = App::new_offline(dummy_client(), None);
    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: " Confirm Resolve Hunk 1 ".to_owned(),
        header: "Dry-Run Preview: ord resolve --take ours --hunk 1 -- src/lib.rs".to_owned(),
        lines: vec![
            long_wrapped_text("+first_change =", "FIRST_END"),
            long_wrapped_text("-second_change =", "SECOND_END"),
            long_wrapped_text("+third_change =", "CONFIRM_TAIL_MARKER"),
        ],
        confirm_prompt: "Press [y] to resolve, or [n]/[Esc] to cancel.".to_owned(),
        scroll: 0,
        action: ConfirmAction::ResolveTake {
            path: "src/lib.rs".to_owned(),
            side: "ours".to_owned(),
            hunk: Some(1),
        },
    }));

    let top_screen = buffer_to_string(&draw_buffer(&app, 68, 16));
    assert!(
        !top_screen.contains("CONFIRM_TAIL_MARKER"),
        "tail of long wrapped preview should start below the fold:\n{top_screen}"
    );

    // Scroll down via PageDown past the bottom: must reach wrapped tail (scroll > 2 logical lines)
    // and clamp cleanly without overscrolling into blank space.
    for _ in 0..10 {
        app.handle_key(key(KeyCode::PageDown));
    }
    let max_scroll = match &app.modal {
        Some(ActiveModal::Confirm(c)) => c.scroll,
        other => panic!("expected ConfirmModal, got {other:?}"),
    };
    assert!(
        max_scroll > 2,
        "wrapped max_scroll must exceed logical line count (3 - 1 = 2), got {max_scroll}"
    );
    let bottom_screen = buffer_to_string(&draw_buffer(&app, 68, 16));
    assert!(
        bottom_screen.contains("CONFIRM_TAIL_MARKER"),
        "scrolling to bottom must reveal final wrapped line:\n{bottom_screen}"
    );

    // Extra j and mouse wheel down must stay clamped at max_scroll.
    app.handle_key(key(KeyCode::Char('j')));
    assert!(app.handle_mouse(wheel_down(34, 8)));
    match &app.modal {
        Some(ActiveModal::Confirm(c)) => assert_eq!(c.scroll, max_scroll),
        other => panic!("expected ConfirmModal, got {other:?}"),
    }

    // Widening terminal reduces wrapped rows; rendering clamps oversized scroll and `k` steps down immediately.
    let wide_screen = buffer_to_string(&draw_buffer(&app, 140, 22));
    assert!(
        wide_screen.contains("CONFIRM_TAIL_MARKER"),
        "widening terminal must clamp rendered scroll so tail stays visible:\n{wide_screen}"
    );
    app.handle_key(key(KeyCode::Char('k')));
    match &app.modal {
        Some(ActiveModal::Confirm(c)) => assert!(
            c.scroll < max_scroll,
            "pressing k after resize must step down from clamped scroll"
        ),
        other => panic!("expected ConfirmModal, got {other:?}"),
    }

    // 2. Short preview that fits in viewport: scroll must stay clamped at 0.
    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: " Confirm Resolve ".to_owned(),
        header: "Dry-Run Preview: short".to_owned(),
        lines: vec!["line 1".to_owned(), "line 2".to_owned()],
        confirm_prompt: "Press [y] or [n].".to_owned(),
        scroll: 0,
        action: ConfirmAction::Undo,
    }));
    let _ = draw_buffer(&app, 80, 20);
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::PageDown));
    assert!(app.handle_mouse(wheel_down(40, 10)));
    match &app.modal {
        Some(ActiveModal::Confirm(c)) => assert_eq!(
            c.scroll, 0,
            "short ConfirmModal preview that fits viewport must clamp scroll at 0"
        ),
        other => panic!("expected ConfirmModal, got {other:?}"),
    }
}
