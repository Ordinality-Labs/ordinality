//! Tests for background worker, lazy tabs, staleness discarding, and keyboard ergonomics.

use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, PaneFocus, Tab, TabLoadState};
use ord_tui::client::OrdClient;
use ord_tui::modal::{ActiveModal, ConfirmAction, ConfirmModal};
use ord_tui::model::{
    AgentListData, AgentRunSummary, AgentShowData, BlameData, BlameLine, DiffData, DiffFile,
    DiffSummary, EvologData, EvologEntry, FileListData, LogRevision, OpEntry, OpLogData,
    RehearsePlanData, RehearseWavePlacement, RehearseWavePlan, RehearseWaveRow, ResolveConflict,
    ResolveListData, ResolveShowData, ResolveShowEntry, ResolveSideSummary, StatusChange,
    UndoPlanData, VerifyData,
};
use ord_tui::ui;
use ord_tui::worker::{WorkerPayload, WorkerResponse};

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord-nonexistent-for-unit-test"),
        PathBuf::from("/tmp/ord-tui-unit"),
        "5s".to_owned(),
    )
}

fn render_to_string(app: &App) -> String {
    let backend = TestBackend::new(120, 32);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

#[test]
fn ctrl_c_exits_from_every_mode_and_modal() {
    // Normal mode
    let mut app = App::new_offline(dummy_client(), None);
    app.handle_key(ctrl('c'));
    assert!(app.should_quit, "Ctrl+c must quit from normal mode");

    // Filter input mode
    let mut app = App::new_offline(dummy_client(), None);
    app.handle_key(key(KeyCode::Char('/')));
    assert!(app.filter_editing);
    app.handle_key(ctrl('c'));
    assert!(app.should_quit, "Ctrl+c must quit from filter input mode");

    // Help modal
    let mut app = App::new_offline(dummy_client(), None);
    app.handle_key(key(KeyCode::Char('?')));
    assert!(app.show_help);
    app.handle_key(ctrl('c'));
    assert!(app.should_quit, "Ctrl+c must quit from help modal");

    // Undo confirmation modal
    let mut app = App::new_offline(dummy_client(), None);
    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: " Confirm Selective Agent Run Undo ".to_owned(),
        header: "Dry-Run Preview: ord undo --run run-1".to_owned(),
        lines: vec![],
        confirm_prompt: "Press [y] to execute, or [n]/[Esc] to cancel.".to_owned(),
        scroll: 0,
        action: ConfirmAction::AgentUndo {
            run_id: "run-1".to_owned(),
            plan: UndoPlanData::default(),
        },
    }));
    app.handle_key(ctrl('c'));
    assert!(
        app.should_quit,
        "Ctrl+c must quit from undo confirmation modal"
    );
}

#[test]
fn startup_loads_only_status_and_marks_other_tabs_unloaded_until_visited() {
    let mut app = App::new(dummy_client(), None);

    // Only Tab::Status is Loading; all other 7 tabs remain Unloaded.
    assert_eq!(app.tab_states[Tab::Status.index()], TabLoadState::Loading);
    for tab in Tab::ALL.iter().copied().filter(|&t| t != Tab::Status) {
        assert_eq!(
            app.tab_states[tab.index()],
            TabLoadState::Unloaded,
            "tab {tab:?} should start Unloaded"
        );
    }

    // Loading indicator is visible while request is in flight.
    if app.is_loading() {
        let screen = render_to_string(&app);
        assert!(
            screen.contains("[Loading...]"),
            "expected loading indicator while background fetch is in flight:\n{screen}"
        );
    }

    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.tab_states[Tab::Status.index()], TabLoadState::Loaded);

    // Switching to Log triggers lazy load for Log only.
    app.handle_key(key(KeyCode::Char('2')));
    assert_eq!(app.active_tab, Tab::Log);
    assert!(matches!(
        app.tab_states[Tab::Log.index()],
        TabLoadState::Loading | TabLoadState::Loaded
    ));
    assert_eq!(app.tab_states[Tab::Diff.index()], TabLoadState::Unloaded);
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.tab_states[Tab::Log.index()], TabLoadState::Loaded);

    // Pressing 'r' refreshes active tab and marks all other tabs Dirty.
    app.handle_key(key(KeyCode::Char('r')));
    assert_eq!(app.tab_states[Tab::Status.index()], TabLoadState::Dirty);
    assert_eq!(app.tab_states[Tab::Diff.index()], TabLoadState::Dirty);
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.tab_states[Tab::Log.index()], TabLoadState::Loaded);
}

#[test]
fn stale_blame_and_agent_responses_are_discarded_by_request_id() {
    let mut app = App::new_offline(dummy_client(), None);

    // Dispatch two blame requests; request 1 is superseded by request 2.
    app.request_blame("first.rs");
    app.request_blame("second.rs");

    // Apply newer response (id 2), then stale response (id 1) arriving late.
    app.apply_worker_response(WorkerResponse {
        id: 2,
        payload: WorkerPayload::Blame(Ok(BlameData {
            revision: "rev2".to_owned(),
            path: "second.rs".to_owned(),
            lines: vec![BlameLine {
                line_number: 1,
                change_id: "c2".to_owned(),
                revision: "rev2".to_owned(),
                timestamp: "now".to_owned(),
                signer: "alice".to_owned(),
                provenance: None,
                origin_path: None,
                content: "second content".to_owned(),
            }],
        })),
    });
    app.apply_worker_response(WorkerResponse {
        id: 1,
        payload: WorkerPayload::Blame(Ok(BlameData {
            revision: "rev1".to_owned(),
            path: "first.rs".to_owned(),
            lines: vec![BlameLine {
                line_number: 1,
                change_id: "c1".to_owned(),
                revision: "rev1".to_owned(),
                timestamp: "old".to_owned(),
                signer: "bob".to_owned(),
                provenance: None,
                origin_path: None,
                content: "stale first content".to_owned(),
            }],
        })),
    });
    assert_eq!(app.blame.path, "second.rs");
    assert_eq!(app.blame.lines[0].content, "second content");

    // Same for AgentShow: id 3 superseded by id 4.
    app.agents = AgentListData {
        runs: vec![
            AgentRunSummary {
                run_id: "run-1".to_owned(),
                workload: Some("a1".to_owned()),
                status: "ok".to_owned(),
                started_at: "t1".to_owned(),
                ended_at: None,
                operations: 1,
                undone: false,
                duration_secs: None,
                description: None,
                command: None,
                exit_code: None,
            },
            AgentRunSummary {
                run_id: "run-2".to_owned(),
                workload: Some("a2".to_owned()),
                status: "ok".to_owned(),
                started_at: "t2".to_owned(),
                ended_at: None,
                operations: 2,
                undone: false,
                duration_secs: None,
                description: None,
                command: None,
                exit_code: None,
            },
        ],
    };
    app.agent_selected = 0;
    app.request_selected_agent_detail(); // id 3
    app.agent_selected = 1;
    app.request_selected_agent_detail(); // id 4

    app.apply_worker_response(WorkerResponse {
        id: 4,
        payload: WorkerPayload::AgentShow(Ok(AgentShowData {
            run_id: "run-2".to_owned(),
            workload: Some("a2".to_owned()),
            status: "ok".to_owned(),
            started_at: "t2".to_owned(),
            ended_at: None,
            operations: 2,
            undone: false,
            changed_paths: vec![],
            changes: vec![],
        })),
    });
    app.apply_worker_response(WorkerResponse {
        id: 3,
        payload: WorkerPayload::AgentShow(Ok(AgentShowData {
            run_id: "run-1".to_owned(),
            workload: Some("a1".to_owned()),
            status: "ok".to_owned(),
            started_at: "t1".to_owned(),
            ended_at: None,
            operations: 1,
            undone: false,
            changed_paths: vec![],
            changes: vec![],
        })),
    });
    assert_eq!(
        app.agent_detail.as_ref().map(|d| d.run_id.as_str()),
        Some("run-2")
    );
}

#[test]
fn slash_filter_works_case_insensitively_across_all_seven_list_tabs() {
    let mut app = App::new_offline(dummy_client(), None);
    app.status.changes = vec![
        StatusChange {
            path: "src/Alpha.rs".to_owned(),
            kind: "modified".to_owned(),
            line_endings: None,
        },
        StatusChange {
            path: "src/Beta.rs".to_owned(),
            kind: "added".to_owned(),
            line_endings: None,
        },
    ];
    app.log.revisions = vec![
        LogRevision {
            change_id: "c1".to_owned(),
            revision: "r1".to_owned(),
            parents: vec![],
            effective_parents: vec![],
            time: 0,
            timestamp: String::new(),
            signer: "alice".to_owned(),
            agent_run: None,
            tag: None,
            description: "Fix Parser".to_owned(),
            working_copy: false,
            has_conflict: false,
            branches: vec!["main".to_owned()],
            remotes: vec![],
            tags: vec![],
        },
        LogRevision {
            change_id: "c2".to_owned(),
            revision: "r2".to_owned(),
            parents: vec![],
            effective_parents: vec![],
            time: 0,
            timestamp: String::new(),
            signer: "bob".to_owned(),
            agent_run: None,
            tag: None,
            description: "Add Docs".to_owned(),
            working_copy: false,
            has_conflict: false,
            branches: vec![],
            remotes: vec![],
            tags: vec![],
        },
    ];
    app.diff = DiffData {
        from: None,
        to: String::new(),
        files: vec![
            DiffFile {
                path: "Cargo.toml".to_owned(),
                change: "modified".to_owned(),
                binary: false,
                insertions: Some(1),
                deletions: Some(0),
                old_path: None,
                patch: Some("+line\n".to_owned()),
            },
            DiffFile {
                path: "README.md".to_owned(),
                change: "modified".to_owned(),
                binary: false,
                insertions: Some(1),
                deletions: Some(0),
                old_path: None,
                patch: Some("+doc\n".to_owned()),
            },
        ],
        summary: DiffSummary::default(),
    };
    app.files = FileListData {
        revision: String::new(),
        files: vec!["a/foo.rs".to_owned(), "b/bar.rs".to_owned()],
        conflicted: vec![],
    };
    app.evolog = EvologData {
        revision: String::new(),
        entries: vec![
            EvologEntry {
                change_id: "c1".to_owned(),
                revision: "r1".to_owned(),
                timestamp: String::new(),
                signer: "alice".to_owned(),
                op_id: None,
                op_type: Some("describe".to_owned()),
                tags: vec![],
                description: "First".to_owned(),
                predecessors: vec![],
                is_working_copy: false,
            },
            EvologEntry {
                change_id: "c2".to_owned(),
                revision: "r2".to_owned(),
                timestamp: String::new(),
                signer: "bob".to_owned(),
                op_id: None,
                op_type: Some("rebase".to_owned()),
                tags: vec![],
                description: "Second".to_owned(),
                predecessors: vec![],
                is_working_copy: false,
            },
        ],
    };
    app.conflicts = ResolveListData {
        schema: String::new(),
        mode: String::new(),
        revision: String::new(),
        is_working_copy: true,
        conflicts: vec![
            ResolveConflict {
                path: "conflict_one.rs".to_owned(),
                kind: "text".to_owned(),
                origin: Some("merge".to_owned()),
                multi_sided: false,
                modified_on_disk: false,
                hunk_count: Some(1),
                sides: vec![
                    ResolveSideSummary {
                        role: "add".to_owned(),
                        label: "ours".to_owned(),
                        kind: "file".to_owned(),
                        detail: Some("10 bytes".to_owned()),
                    },
                    ResolveSideSummary {
                        role: "base".to_owned(),
                        label: "base".to_owned(),
                        kind: "file".to_owned(),
                        detail: Some("8 bytes".to_owned()),
                    },
                    ResolveSideSummary {
                        role: "add".to_owned(),
                        label: "theirs".to_owned(),
                        kind: "file".to_owned(),
                        detail: Some("12 bytes".to_owned()),
                    },
                ],
            },
            ResolveConflict {
                path: "conflict_two.rs".to_owned(),
                kind: "binary".to_owned(),
                origin: Some("rebase".to_owned()),
                multi_sided: false,
                modified_on_disk: false,
                hunk_count: None,
                sides: vec![],
            },
        ],
    };
    app.agents = AgentListData {
        runs: vec![
            AgentRunSummary {
                run_id: "run-alpha".to_owned(),
                workload: Some("planner".to_owned()),
                status: "ok".to_owned(),
                started_at: String::new(),
                ended_at: None,
                operations: 1,
                undone: false,
                duration_secs: None,
                description: None,
                command: None,
                exit_code: None,
            },
            AgentRunSummary {
                run_id: "run-beta".to_owned(),
                workload: Some("coder".to_owned()),
                status: "ok".to_owned(),
                started_at: String::new(),
                ended_at: None,
                operations: 1,
                undone: false,
                duration_secs: None,
                description: None,
                command: None,
                exit_code: None,
            },
        ],
    };
    app.oplog = OpLogData {
        operations: vec![
            OpEntry {
                op_id: "op-1111".to_owned(),
                op_type: "init".to_owned(),
                signer: "alice".to_owned(),
                ..OpEntry::default()
            },
            OpEntry {
                op_id: "op-2222".to_owned(),
                op_type: "save".to_owned(),
                signer: "bob".to_owned(),
                workload: Some("builder".to_owned()),
                ..OpEntry::default()
            },
        ],
    };

    let cases: [(Tab, &str); 8] = [
        (Tab::Status, "BETA"),
        (Tab::Log, "parser"),
        (Tab::Diff, "readme"),
        (Tab::Blame, "BAR"),
        (Tab::Evolog, "rebase"),
        (Tab::Conflicts, "two"),
        (Tab::Agents, "CODER"),
        (Tab::Oplog, "save"),
    ];

    for (tab, query) in cases {
        let filter_key = if tab == Tab::Log { 'f' } else { '/' };
        app.active_tab = tab;
        app.handle_key(key(KeyCode::Char(filter_key)));
        assert!(app.filter_editing);
        for ch in query.chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        // Enter keeps the filter and exits edit mode.
        app.handle_key(key(KeyCode::Enter));
        assert!(!app.filter_editing);
        assert_eq!(app.active_filter(), query);
        let filtered_len = match tab {
            Tab::Status => app.filtered_status_indices().len(),
            Tab::Log => app.filtered_log_indices().len(),
            Tab::Diff => app.filtered_diff_indices().len(),
            Tab::Blame => app.filtered_blame_file_indices().len(),
            Tab::Evolog => app.filtered_evolog_indices().len(),
            Tab::Conflicts => app.filtered_conflict_indices().len(),
            Tab::Agents => app.filtered_agent_indices().len(),
            Tab::ProofAndWaves => 0,
            Tab::PullRequests => app.filtered_pr_indices().len(),
            Tab::Workspaces => app.filtered_workspace_indices().len(),
            Tab::Oplog => app.filtered_oplog_indices().len(),
        };
        assert_eq!(filtered_len, 1, "expected 1 filtered match on {tab:?}");

        // Esc in filter edit mode clears the filter.
        app.handle_key(key(KeyCode::Char(filter_key)));
        app.handle_key(key(KeyCode::Esc));
        assert!(!app.filter_editing);
        assert!(app.active_filter().is_empty());
    }
}

#[test]
fn jump_half_page_tab_focus_and_independent_detail_scroll_offsets() {
    let mut app = App::new_offline(dummy_client(), None);
    app.viewport_height.set(10);

    // Populate 30 status changes + long warnings so both list and detail can scroll.
    app.status.changes = (0..30)
        .map(|i| StatusChange {
            path: format!("file_{i:02}.rs"),
            kind: "modified".to_owned(),
            line_endings: None,
        })
        .collect();
    app.status.warnings = (0..30).map(|i| format!("warning {i}")).collect();

    // Test list navigation: Ctrl+d (half-page = 5), Ctrl+u, G (bottom), g (top)
    app.handle_key(ctrl('d'));
    assert_eq!(app.status_selected, 5);
    app.handle_key(ctrl('u'));
    assert_eq!(app.status_selected, 0);
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.status_selected, 29);
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.status_selected, 0);

    // Tab toggles focus to Right pane, and j/Ctrl+d/G/g scroll status_scroll independently.
    assert_eq!(app.focused_pane, PaneFocus::Left);
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Right);
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.status_scroll, 1);
    app.handle_key(ctrl('d'));
    assert_eq!(app.status_scroll, 6);
    app.handle_key(key(KeyCode::Char('G')));
    assert!(app.status_scroll > 6);
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.status_scroll, 0);

    // '[' and ']' switch tabs and reset pane focus to Left.
    app.handle_key(key(KeyCode::Char(']')));
    assert_eq!(app.active_tab, Tab::Log);
    assert_eq!(app.focused_pane, PaneFocus::Left);
    app.handle_key(key(KeyCode::Char('[')));
    assert_eq!(app.active_tab, Tab::Status);

    // Populate > viewport_height detail lines per tab so independent scroll offsets stay valid under clamping.
    let twenty_lines = (0..20)
        .map(|i| format!("line {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    app.log.revisions = vec![serde_json::from_value(serde_json::json!({
        "change_id": "chg-1", "revision": "rev-1", "description": twenty_lines
    }))
    .expect("log fixture")];
    app.diff.files = vec![serde_json::from_value(serde_json::json!({
        "path": "src/lib.rs", "change": "modified", "patch": twenty_lines
    }))
    .expect("diff fixture")];
    app.blame.lines = (1..=20)
        .map(|n| {
            serde_json::from_value(serde_json::json!({
                "line_number": n, "revision": "r", "change_id": "c", "signer": "a", "content": "x"
            }))
            .expect("blame fixture")
        })
        .collect();
    app.agent_detail = Some(AgentShowData {
        run_id: "run-1".to_owned(),
        changes: (0..15)
            .map(|i| {
                serde_json::from_value(
                    serde_json::json!({"path": format!("f_{i}.rs"), "action": "modified"}),
                )
                .expect("agent change fixture")
            })
            .collect(),
        ..AgentShowData::default()
    });

    app.active_tab = Tab::Status;
    app.focused_pane = PaneFocus::Right;
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.status_scroll, 1);

    app.active_tab = Tab::Log;
    app.focused_pane = PaneFocus::Right;
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.log_scroll, 2);

    app.active_tab = Tab::Diff;
    app.focused_pane = PaneFocus::Right;
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.diff_scroll, 3);

    app.active_tab = Tab::Blame;
    app.focused_pane = PaneFocus::Right;
    app.handle_key(ctrl('d'));
    assert_eq!(app.blame_scroll, 5);

    app.active_tab = Tab::Agents;
    app.focused_pane = PaneFocus::Right;
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.agent_scroll, 1);

    app.active_tab = Tab::ProofAndWaves;
    app.verify = Some(VerifyData {
        warnings: (0..15).map(|i| format!("w {i}")).collect(),
        ..VerifyData::default()
    });
    app.rehearse = Some(RehearsePlanData {
        stage: "plan".to_owned(),
        complete: true,
        waves: Some(RehearseWavePlan {
            waves: vec![RehearseWaveRow {
                wave: 1,
                members: (0..15)
                    .map(|index| RehearseWavePlacement {
                        index,
                        explanation: "m".to_owned(),
                    })
                    .collect(),
                verified: true,
            }],
            ..RehearseWavePlan::default()
        }),
        ..RehearsePlanData::default()
    });
    app.focused_pane = PaneFocus::Left;
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.proof_scroll, 2);
    assert_eq!(app.waves_scroll, 0);

    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Right);
    app.handle_key(ctrl('d'));
    assert_eq!(app.proof_scroll, 2);
    assert_eq!(app.waves_scroll, 5);

    // Ensure help modal and footer render updated keybinding hints cleanly.
    app.show_help = true;
    let help_screen = render_to_string(&app);
    assert!(help_screen.contains("Ctrl+d / Ctrl+u"));
    assert!(help_screen.contains("Ctrl+c"));
    assert!(help_screen.contains("Tab / Shift+Tab"));
}

#[test]
fn conflicts_tab_supports_split_focus_scrolling_stale_rejection_and_side_picker() {
    let mut app = App::new_offline(dummy_client(), None);
    app.viewport_height.set(10);
    app.active_tab = Tab::Conflicts;
    assert!(Tab::Conflicts.is_split());

    app.conflicts = ResolveListData {
        schema: "pqvcs/resolve/v1".to_owned(),
        mode: "list".to_owned(),
        revision: "rev1".to_owned(),
        is_working_copy: true,
        conflicts: vec![
            ResolveConflict {
                path: "alpha.rs".to_owned(),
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
            },
            ResolveConflict {
                path: "beta.bin".to_owned(),
                kind: "binary".to_owned(),
                origin: Some("rebase".to_owned()),
                multi_sided: false,
                modified_on_disk: false,
                hunk_count: None,
                sides: vec![],
            },
        ],
    };

    // Request preview for alpha.rs (id 1), then supersede with beta.bin (id 2).
    app.conflict_selected = 0;
    app.request_selected_conflict_preview(); // id 1
    app.conflict_selected = 1;
    app.request_selected_conflict_preview(); // id 2

    let preview_body = (0..30)
        .map(|i| format!("line {i}: conflict preview"))
        .collect::<Vec<_>>()
        .join("\n");
    app.apply_worker_response(WorkerResponse {
        id: 2,
        payload: WorkerPayload::ConflictShow(Ok(ResolveShowData {
            schema: "pqvcs/resolve/v1".to_owned(),
            mode: "show".to_owned(),
            revision: "rev1".to_owned(),
            is_working_copy: true,
            conflicts: vec![ResolveShowEntry {
                path: "beta.bin".to_owned(),
                kind: "binary".to_owned(),
                origin: Some("rebase".to_owned()),
                multi_sided: false,
                modified_on_disk: false,
                hunk_count: None,
                hunks: vec![],
                sides: vec![],
                preview: preview_body,
            }],
        })),
    });
    // Stale id 1 arrives late and must be ignored.
    app.apply_worker_response(WorkerResponse {
        id: 1,
        payload: WorkerPayload::ConflictShow(Ok(ResolveShowData {
            schema: "pqvcs/resolve/v1".to_owned(),
            mode: "show".to_owned(),
            revision: "rev1".to_owned(),
            is_working_copy: true,
            conflicts: vec![ResolveShowEntry {
                path: "alpha.rs".to_owned(),
                kind: "text".to_owned(),
                origin: Some("merge".to_owned()),
                multi_sided: false,
                modified_on_disk: true,
                hunk_count: Some(2),
                hunks: vec![],
                sides: vec![],
                preview: "stale".to_owned(),
            }],
        })),
    });
    assert_eq!(
        app.conflict_preview.as_ref().map(|p| p.path.as_str()),
        Some("beta.bin")
    );

    // Tab switches focus to the right preview pane and enables scrolling.
    assert_eq!(app.focused_pane, PaneFocus::Left);
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Right);

    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.conflict_scroll, 1);
    app.handle_key(ctrl('d'));
    assert_eq!(app.conflict_scroll, 6);
    app.handle_key(key(KeyCode::Char('G')));
    assert!(app.conflict_scroll > 6);
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.conflict_scroll, 0);
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.conflict_scroll, 10);
    app.handle_key(key(KeyCode::PageUp));
    assert_eq!(app.conflict_scroll, 0);

    // Render split pane and confirm both left list and right preview are drawn.
    let screen = render_to_string(&app);
    assert!(screen.contains("Conflict Preview"));
    assert!(screen.contains("beta.bin"));

    // Select alpha.rs and open the take-side picker; verify side details come from `sides`.
    app.focused_pane = PaneFocus::Left;
    app.conflict_selected = 0;
    app.handle_key(key(KeyCode::Char('t')));
    let Some(ord_tui::modal::ActiveModal::Picker(picker)) = &app.modal else {
        panic!("expected take-side picker modal");
    };
    assert_eq!(picker.items.len(), 3);
    assert_eq!(picker.items[0].detail, "file (100 bytes)");
    assert_eq!(picker.items[1].detail, "file (80 bytes)");
    assert_eq!(picker.items[2].detail, "file (120 bytes)");
}
