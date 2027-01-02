//! Unit tests for read-only `Tab::Diff` drill-down from `Oplog`, `Agents`, and `Evolog`.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use crate::app::{App, PaneFocus, Tab};
use crate::client::{parse_envelope, OrdClient};
use crate::client_args::{
    build_diff_args, build_diff_range_args, build_op_diff_patch_args, build_op_show_patch_args,
};
use crate::client_lifecycle::build_agent_diff_args;
use crate::config::DiffLayout;
use crate::keymap::{Action, Keymap};
use crate::model::{
    AgentListData, AgentRunSummary, DiffData, DiffFile, DiffSummary, EvologData, EvologEntry,
    OpEntry, OpLogData,
};
use crate::model_diff::{AgentDiffData, DiffTarget, OpDiffData, OpShowPatchData};
use crate::theme::Theme;
use crate::ui::draw;
use crate::ui_diff_split::{project_patch_lines_call_count, reset_project_patch_lines_call_count};

fn offline_app() -> App {
    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    App::new_offline(client, None)
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn render_text(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal
        .draw(|frame| draw(frame, app))
        .expect("render frame");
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

fn sample_diff_data() -> DiffData {
    DiffData {
        from: Some("rev0".to_owned()),
        to: "rev1".to_owned(),
        to_tree: Some("tree1".to_owned()),
        files: vec![DiffFile {
            path: "src/lib.rs".to_owned(),
            change: "modified".to_owned(),
            binary: false,
            insertions: Some(1),
            deletions: Some(1),
            old_path: None,
            patch: Some(
                "diff --ord a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n"
                    .to_owned(),
            ),
        }],
        summary: DiffSummary {
            files: 1,
            insertions: 1,
            deletions: 1,
        },
    }
}

#[test]
fn builds_diff_range_and_op_patch_args() {
    assert_eq!(build_diff_args(None, None), vec!["diff"]);
    assert_eq!(
        build_diff_args(Some("abc123"), Some("src/lib.rs")),
        vec!["diff", "-r", "abc123", "--", "src/lib.rs"]
    );
    assert_eq!(
        build_diff_range_args("rev-a", "rev-b", None),
        vec!["diff", "--from", "rev-a", "--to", "rev-b"]
    );
    assert_eq!(
        build_diff_range_args("rev-a", "rev-b", Some("-dash.rs")),
        vec!["diff", "--from", "rev-a", "--to", "rev-b", "--", "-dash.rs"]
    );
    assert_eq!(
        build_op_show_patch_args("op123456"),
        vec!["op", "show", "--patch", "--", "op123456"]
    );
    assert_eq!(
        build_op_diff_patch_args("op1", None),
        vec!["op", "diff", "--patch", "--from", "op1"]
    );
    assert_eq!(
        build_op_diff_patch_args("op1", Some("op2")),
        vec!["op", "diff", "--patch", "--from", "op1", "--to", "op2"]
    );
    assert_eq!(
        build_agent_diff_args("run-001"),
        vec!["agent", "diff", "run-001"]
    );
}

#[test]
fn normalizes_op_show_op_diff_and_agent_diff_envelopes_into_diff_data() {
    let op_show_json = r#"{
        "schema": "ordinality.cli.v1",
        "command": "op show",
        "ok": true,
        "data": {
            "op_id": "op_111122223333",
            "working_copy": {"before": "rev_before", "after": "rev_after", "changed": true},
            "stat": [
                {
                    "status": "modified",
                    "path": "src/main.rs",
                    "insertions": 3,
                    "deletions": 1,
                    "binary": false,
                    "patch": "@@ -1 +1,3 @@\n-a\n+b\n+c\n+d\n"
                },
                {
                    "status": "added",
                    "path": "assets/logo.png",
                    "insertions": null,
                    "deletions": null,
                    "binary": true,
                    "patch": null
                }
            ]
        },
        "error": null
    }"#;
    let op_show: OpShowPatchData =
        parse_envelope("op show", op_show_json, "", Some(0)).expect("parse op show --patch");
    let diff = op_show.into_diff_data();
    assert_eq!(diff.from.as_deref(), Some("rev_before"));
    assert_eq!(diff.to, "rev_after");
    assert!(diff.to_tree.is_none());
    assert_eq!(diff.files.len(), 2);
    assert_eq!(diff.files[0].change, "modified");
    assert_eq!(diff.files[0].path, "src/main.rs");
    assert!(diff.files[1].binary);
    assert_eq!(diff.summary.files, 2);
    assert_eq!(diff.summary.insertions, 3);
    assert_eq!(diff.summary.deletions, 1);

    let op_diff_json = r#"{
        "schema": "ordinality.cli.v1",
        "command": "op diff",
        "ok": true,
        "data": {
            "working_copy": {"before": "wc_old", "after": "wc_new", "changed": true},
            "stat": [
                {
                    "status": "deleted",
                    "path": "old.txt",
                    "insertions": 0,
                    "deletions": 4,
                    "binary": false,
                    "patch": "@@ -1,4 +0,0 @@\n-1\n-2\n-3\n-4\n"
                }
            ]
        },
        "error": null
    }"#;
    let op_diff: OpDiffData =
        parse_envelope("op diff", op_diff_json, "", Some(0)).expect("parse op diff --patch");
    let diff2 = op_diff.into_diff_data();
    assert_eq!(diff2.from.as_deref(), Some("wc_old"));
    assert_eq!(diff2.to, "wc_new");
    assert_eq!(diff2.files.len(), 1);
    assert_eq!(diff2.files[0].change, "deleted");
    assert_eq!(diff2.summary.files, 1);
    assert_eq!(diff2.summary.deletions, 4);

    let agent_diff_json = r#"{
        "schema": "ordinality.cli.v1",
        "command": "agent diff",
        "ok": true,
        "data": {
            "run_id": "run_abcdef012345",
            "files": [
                {
                    "path": "src/agent.rs",
                    "change": "added",
                    "binary": false,
                    "insertions": 5,
                    "deletions": 0,
                    "patch": "@@ -0,0 +1,5 @@\n+fn f() {}\n"
                }
            ],
            "summary": {"files": 1, "insertions": 5, "deletions": 0}
        },
        "error": null
    }"#;
    let agent_diff: AgentDiffData =
        parse_envelope("agent diff", agent_diff_json, "", Some(0)).expect("parse agent diff");
    let diff3 = agent_diff.into_diff_data();
    assert_eq!(diff3.to, "run_abcdef012345");
    assert_eq!(diff3.files.len(), 1);
    assert_eq!(diff3.files[0].path, "src/agent.rs");
    assert_eq!(diff3.summary.insertions, 5);
}

#[test]
fn diff_target_read_only_and_revision_semantics() {
    assert!(!DiffTarget::WorkingCopy { path: None }.is_read_only());
    assert!(!DiffTarget::Revision {
        rev: "r1".to_owned(),
        read_only: false,
    }
    .is_read_only());
    assert!(DiffTarget::Revision {
        rev: "r1".to_owned(),
        read_only: true,
    }
    .is_read_only());
    assert!(DiffTarget::RevisionRange {
        from: "r0".to_owned(),
        to: "r1".to_owned(),
    }
    .is_read_only());
    assert!(DiffTarget::OpShow {
        op_id: "op1".to_owned(),
    }
    .is_read_only());
    assert!(DiffTarget::OpDiff {
        from: "op1".to_owned(),
        to: None,
    }
    .is_read_only());
    assert!(DiffTarget::AgentRun {
        run_id: "run1".to_owned(),
    }
    .is_read_only());
}

#[test]
fn oplog_agent_and_evolog_drilldown_preserves_selection_and_refresh_target() {
    let mut app = offline_app();
    app.oplog = OpLogData {
        operations: vec![
            OpEntry {
                op_id: "op_aaaa111122223333".to_owned(),
                op_type: "save".to_owned(),
                ..OpEntry::default()
            },
            OpEntry {
                op_id: "op_bbbb444455556666".to_owned(),
                op_type: "rebase".to_owned(),
                ..OpEntry::default()
            },
        ],
    };
    app.agents = AgentListData {
        runs: vec![
            AgentRunSummary {
                run_id: "run_000011112222".to_owned(),
                workload: Some("bot-a".to_owned()),
                status: "closed".to_owned(),
                started_at: "2026-01-01T00:00:00Z".to_owned(),
                ended_at: Some("2026-01-01T00:01:00Z".to_owned()),
                operations: 1,
                undone: false,
                duration_secs: Some(60),
                description: None,
                command: None,
                exit_code: Some(0),
            },
            AgentRunSummary {
                run_id: "run_333344445555".to_owned(),
                workload: Some("bot-b".to_owned()),
                status: "closed".to_owned(),
                started_at: "2026-01-01T00:02:00Z".to_owned(),
                ended_at: Some("2026-01-01T00:03:00Z".to_owned()),
                operations: 2,
                undone: false,
                duration_secs: Some(60),
                description: None,
                command: None,
                exit_code: Some(0),
            },
        ],
    };
    app.evolog = EvologData {
        revision: "rev_head".to_owned(),
        entries: vec![
            EvologEntry {
                change_id: "chg1".to_owned(),
                revision: "rev_new_12345678".to_owned(),
                timestamp: "2026-01-01T00:00:00Z".to_owned(),
                signer: "alice".to_owned(),
                op_id: None,
                op_type: Some("describe".to_owned()),
                tags: Vec::new(),
                description: "second".to_owned(),
                predecessors: vec!["rev_old_87654321".to_owned()],
                is_working_copy: true,
            },
            EvologEntry {
                change_id: "chg1".to_owned(),
                revision: "rev_init_00001111".to_owned(),
                timestamp: "2026-01-01T00:00:00Z".to_owned(),
                signer: "alice".to_owned(),
                op_id: None,
                op_type: Some("save".to_owned()),
                tags: Vec::new(),
                description: "initial".to_owned(),
                predecessors: Vec::new(),
                is_working_copy: false,
            },
        ],
    };

    // 1. Oplog drill-down via `d` at index 1
    app.active_tab = Tab::Oplog;
    app.oplog_selected = 1;
    app.handle_key(key(KeyCode::Char('d')));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(
        app.diff_target,
        DiffTarget::OpShow {
            op_id: "op_bbbb444455556666".to_owned(),
        }
    );
    assert_eq!(app.diff_return_tab, Some(Tab::Oplog));
    let screen = render_text(&app, 120, 24);
    assert!(screen.contains("[Read-Only]"));
    assert!(!screen.contains("x/L/S"));

    // Pressing `r` keeps the same OpShow target rather than resetting to `@`
    app.handle_key(key(KeyCode::Char('r')));
    assert_eq!(
        app.diff_target,
        DiffTarget::OpShow {
            op_id: "op_bbbb444455556666".to_owned(),
        }
    );

    // Pressing `Esc` returns to Tab::Oplog with selection preserved
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Oplog);
    assert_eq!(app.oplog_selected, 1);
    assert_eq!(app.diff_return_tab, None);

    // 2. Agents drill-down via `d` at index 1
    app.active_tab = Tab::Agents;
    app.agent_selected = 1;
    app.handle_key(key(KeyCode::Char('d')));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(
        app.diff_target,
        DiffTarget::AgentRun {
            run_id: "run_333344445555".to_owned(),
        }
    );
    assert!(app.diff_target_label.starts_with("agent run "));
    assert_eq!(app.diff_return_tab, Some(Tab::Agents));
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Agents);
    assert_eq!(app.agent_selected, 1);

    // 3. Evolog drill-down via `Enter` (with predecessor -> RevisionRange)
    app.active_tab = Tab::Evolog;
    app.evolog_selected = 0;
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(
        app.diff_target,
        DiffTarget::RevisionRange {
            from: "rev_old_87654321".to_owned(),
            to: "rev_new_12345678".to_owned(),
        }
    );
    assert_eq!(app.diff_return_tab, Some(Tab::Evolog));
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Evolog);
    assert_eq!(app.evolog_selected, 0);

    // 4. Evolog drill-down via `d` (empty predecessors -> read-only Revision)
    app.evolog_selected = 1;
    app.handle_key(key(KeyCode::Char('d')));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(
        app.diff_target,
        DiffTarget::Revision {
            rev: "rev_init_00001111".to_owned(),
            read_only: true,
        }
    );
    assert!(app.diff_target.is_read_only());

    // When a filter is active in Tab::Diff, first Esc clears filter; second Esc returns
    app.tab_filters[Tab::Diff.index()] = "lib".to_owned();
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Diff);
    assert!(app.tab_filters[Tab::Diff.index()].is_empty());
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Evolog);
    assert_eq!(app.evolog_selected, 1);
}

#[test]
fn readonly_diff_blocks_hunk_selection_and_mutation_actions() {
    let readonly_targets = [
        DiffTarget::OpShow {
            op_id: "op1".to_owned(),
        },
        DiffTarget::OpDiff {
            from: "op1".to_owned(),
            to: Some("op2".to_owned()),
        },
        DiffTarget::AgentRun {
            run_id: "run1".to_owned(),
        },
        DiffTarget::RevisionRange {
            from: "r0".to_owned(),
            to: "r1".to_owned(),
        },
        DiffTarget::Revision {
            rev: "r1".to_owned(),
            read_only: true,
        },
    ];

    for target in readonly_targets {
        let mut app = offline_app();
        app.active_tab = Tab::Diff;
        app.diff = sample_diff_data();
        app.diff_target = target;

        for ch in [' ', 'x', 'L', 'S'] {
            app.banner = None;
            app.handle_key(key(KeyCode::Char(ch)));
            assert!(
                app.diff_selected_hunks.is_empty(),
                "hunks must stay empty on read-only diff for key `{ch}`"
            );
            assert!(
                app.modal.is_none(),
                "no mutation modal may open on read-only diff for key `{ch}`"
            );
            let banner = app.banner.as_ref().expect("read-only banner must be shown");
            assert!(!banner.is_error);
            assert!(
                banner.message.contains("read-only"),
                "unexpected banner: {}",
                banner.message
            );
        }
    }

    // Mutable WorkingCopy diff still allows hunk selection and shows mutation hints
    let mut mutable_app = offline_app();
    mutable_app.active_tab = Tab::Diff;
    mutable_app.diff = sample_diff_data();
    mutable_app.diff_target = DiffTarget::WorkingCopy { path: None };
    let screen = render_text(&mutable_app, 120, 24);
    assert!(!screen.contains("[Read-Only]"));
    assert!(screen.contains("x/L/S"));
    mutable_app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(mutable_app.selected_hunk_count(), 1);
}

#[test]
fn sanitizes_control_characters_in_drilldown_labels_and_patches() {
    let mut app = offline_app();
    app.oplog = OpLogData {
        operations: vec![OpEntry {
            op_id: "op_9999aaaa".to_owned(),
            op_type: "save\x1b[31m\u{202e}evil".to_owned(),
            ..OpEntry::default()
        }],
    };
    app.active_tab = Tab::Oplog;
    app.handle_key(key(KeyCode::Char('d')));
    app.diff = DiffData {
        from: None,
        to: "rev1".to_owned(),
        to_tree: None,
        files: vec![DiffFile {
            path: "src/\x1b[31m\u{202e}bad.rs".to_owned(),
            change: "modified".to_owned(),
            binary: false,
            insertions: Some(1),
            deletions: Some(0),
            old_path: None,
            patch: Some("@@ -0,0 +1 @@\n+\x1b]52;c;evil\x07\u{202e}let x = 1;\n".to_owned()),
        }],
        summary: DiffSummary {
            files: 1,
            insertions: 1,
            deletions: 0,
        },
    };
    let screen = render_text(&app, 120, 24);
    assert!(!screen.contains('\x1b'));
    assert!(!screen.contains('\x07'));
    assert!(!screen.contains('\u{202e}'));
    assert!(screen.contains("[Read-Only]"));
}

#[test]
fn open_diff_action_is_remappable_and_scoped() {
    assert_eq!(Action::from_name("open_diff"), Some(Action::OpenDiff));
    let mut km = Keymap::default();
    assert_eq!(
        km.resolve(key(KeyCode::Char('d')), Tab::Oplog),
        Some(Action::OpenDiff)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('d')), Tab::Agents),
        Some(Action::OpenDiff)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('d')), Tab::Evolog),
        Some(Action::OpenDiff)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('d')), Tab::Status),
        Some(Action::Describe)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('d')), Tab::Log),
        Some(Action::Describe)
    );

    km.set_action_bindings(Action::OpenDiff, &["v".to_owned()])
        .expect("remap open_diff");
    assert_eq!(
        km.resolve(key(KeyCode::Char('v')), Tab::Oplog),
        Some(Action::OpenDiff)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('v')), Tab::Agents),
        Some(Action::OpenDiff)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('v')), Tab::Evolog),
        Some(Action::OpenDiff)
    );
    assert_ne!(
        km.resolve(key(KeyCode::Char('v')), Tab::Status),
        Some(Action::OpenDiff)
    );
}

fn synthetic_rust_patch(total_body_lines: usize) -> String {
    let mut patch = String::from(
        "diff --ord a/src/large_module.rs b/src/large_module.rs\n--- a/src/large_module.rs\n+++ b/src/large_module.rs\n",
    );
    let (mut old_ln, mut new_ln, mut emitted) = (1usize, 1usize, 0usize);
    while emitted < total_body_lines {
        let count = (total_body_lines - emitted).min(500);
        patch.push_str(&format!(
            "@@ -{old_ln},{count} +{new_ln},{count} @@ fn process_chunk_{emitted}()\n"
        ));
        for i in 0..count {
            let idx = emitted + i;
            match idx % 6 {
                0 => {
                    patch.push_str(&format!(
                        "-    let prev_value_{idx}: usize = compute_metric(alpha_{idx}, beta_{idx});\n"
                    ));
                    old_ln += 1;
                }
                1 => {
                    patch.push_str(&format!(
                        "+    let next_value_{idx}: usize = compute_metric(alpha_{idx}, gamma_{idx});\n"
                    ));
                    new_ln += 1;
                }
                _ => {
                    patch.push_str(&format!(
                        "     // context line {idx}: verify state transition for item_{idx}\n"
                    ));
                    old_ln += 1;
                    new_ln += 1;
                }
            }
        }
        emitted += count;
    }
    patch
}

#[test]
fn bench_diff_scroll_and_render_200_cycles() {
    let patch = synthetic_rust_patch(3_000);
    for layout in [DiffLayout::Unified, DiffLayout::SideBySide] {
        let mut app = offline_app();
        app.active_tab = Tab::Diff;
        app.focused_pane = PaneFocus::Right;
        app.diff_layout = layout;
        app.diff.files = vec![make_diff_file("src/large_module.rs", false, Some(&patch))];
        let mut terminal = Terminal::new(TestBackend::new(140, 36)).expect("test terminal");
        terminal.draw(|frame| draw(frame, &app)).expect("init draw");

        let start = std::time::Instant::now();
        for _ in 0..200 {
            app.handle_key(key(KeyCode::Char('j')));
            terminal.draw(|frame| draw(frame, &app)).expect("draw");
        }
        let elapsed = start.elapsed();
        eprintln!(
            "[bench] layout={layout:?} steps=200 total={:.2}ms per_step={:.1}us",
            elapsed.as_secs_f64() * 1_000.0,
            elapsed.as_secs_f64() * 1_000_000.0 / 200.0
        );
        assert!(app.diff_scroll > 0);
    }
}

fn make_diff_file(path: &str, binary: bool, patch: Option<&str>) -> DiffFile {
    DiffFile {
        path: path.to_owned(),
        change: "modified".to_owned(),
        binary,
        insertions: patch.map(|_| 2),
        deletions: patch.map(|_| 2),
        old_path: None,
        patch: patch.map(str::to_owned),
    }
}

fn assert_cached_matches_uncached(app: &App, width: u16, height: u16) {
    let warm_screen = render_text(app, width, height);
    let inner_width = app.diff_right_pane_inner_width();
    let warm_proj = crate::ui_diff::project_selected_diff_patch(app, &app.theme, inner_width);
    let warm_offsets = app.diff_hunk_row_offsets();

    *app.diff_projection_cache.borrow_mut() = None;
    let cold_screen = render_text(app, width, height);
    let cold_proj = crate::ui_diff::project_selected_diff_patch(app, &app.theme, inner_width);

    assert_eq!(warm_screen, cold_screen);
    assert_eq!(warm_proj.lines, cold_proj.lines);
    assert_eq!(warm_offsets, cold_proj.hunk_row_offsets);
}

#[test]
fn diff_projection_cache_invalidates_across_all_state_transitions() {
    let patch_a = concat!(
        "diff --ord a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n",
        "@@ -1,3 +1,3 @@\n-let alpha_long_identifier_name = 1;\n+let alpha_long_identifier_name = 2;\n ctx_a\n",
        "@@ -20,3 +20,3 @@\n-let beta_old = 10;\n+let beta_new = 20;\n ctx_b\n"
    );
    let patch_b = concat!(
        "diff --ord a/src/b.rs b/src/b.rs\n--- a/src/b.rs\n+++ b/src/b.rs\n",
        "@@ -1,2 +1,2 @@\n-fn old_b() {}\n+fn new_b() {}\n"
    );

    let mut app = offline_app();
    app.active_tab = Tab::Diff;
    app.focused_pane = PaneFocus::Right;

    // Placeholder states: None -> binary -> no textual patch -> real patch.
    assert!(render_text(&app, 120, 24).contains("No diff selected."));
    assert_cached_matches_uncached(&app, 120, 24);

    app.diff.files = vec![
        make_diff_file("assets/logo.png", true, None),
        make_diff_file("empty.txt", false, None),
        make_diff_file("src/a.rs", false, Some(patch_a)),
        make_diff_file("src/b.rs", false, Some(patch_b)),
    ];
    assert!(render_text(&app, 120, 24).contains("Binary file changed"));
    assert_cached_matches_uncached(&app, 120, 24);
    app.diff_selected = 1;
    assert!(render_text(&app, 120, 24).contains("(no textual patch)"));
    assert_cached_matches_uncached(&app, 120, 24);

    // File switches, layout toggles, terminal resizes (including narrow fallback).
    for sel in [2, 3, 2] {
        app.diff_selected = sel;
        assert_cached_matches_uncached(&app, 120, 24);
    }
    app.diff_layout = DiffLayout::SideBySide;
    for width in [140, 50, 120] {
        assert_cached_matches_uncached(&app, width, 24);
    }

    // Wrap toggles and horizontal scroll (SideBySide slicing + Unified).
    app.wrap_code = true;
    assert_cached_matches_uncached(&app, 120, 24);
    app.wrap_code = false;
    app.diff_hscroll = 12;
    assert_cached_matches_uncached(&app, 140, 24);
    app.diff_layout = DiffLayout::Unified;
    assert_cached_matches_uncached(&app, 120, 24);
    app.diff_hscroll = 0;

    // Theme changes must invalidate styled output.
    let dark_lines = crate::ui_diff::project_selected_diff_patch(&app, &app.theme, 80)
        .lines
        .clone();
    app.theme = Theme::light();
    let light_lines = crate::ui_diff::project_selected_diff_patch(&app, &app.theme, 80)
        .lines
        .clone();
    assert_ne!(dark_lines, light_lines);
    assert_cached_matches_uncached(&app, 120, 24);
    app.theme = Theme::high_contrast();
    assert_cached_matches_uncached(&app, 120, 24);

    // Hunk focus & selection changes: geometry helpers reuse cache, render updates markers.
    let _ = render_text(&app, 120, 24);
    reset_project_patch_lines_call_count();
    app.diff_focused_hunk = 1;
    app.diff_selected_hunks
        .entry("src/a.rs".to_owned())
        .or_default()
        .insert(2);
    let _ = app.diff_hunk_row_offsets();
    let _ = app.diff_rendered_line_count();
    assert_eq!(project_patch_lines_call_count(), 0);
    let rendered = render_text(&app, 120, 24);
    assert_eq!(project_patch_lines_call_count(), 1);
    assert!(rendered.contains(">[x] #2"));
    assert_cached_matches_uncached(&app, 120, 24);

    // Direct app.diff replacement with the same file path invalidates via content fingerprint.
    let updated_patch =
        "diff --ord a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n-x\n+brand_new_token\n";
    app.diff = DiffData {
        from: Some("rev1".to_owned()),
        to: "rev2".to_owned(),
        to_tree: None,
        files: vec![make_diff_file("src/a.rs", false, Some(updated_patch))],
        summary: DiffSummary {
            files: 1,
            insertions: 1,
            deletions: 1,
        },
    };
    app.diff_selected = 0;
    assert!(render_text(&app, 120, 24).contains("brand_new_token"));
    assert_cached_matches_uncached(&app, 120, 24);
}

#[test]
fn diff_projection_cache_runs_once_across_100_in_hunk_scroll_and_render_steps() {
    let patch = synthetic_rust_patch(3_000);
    for layout in [DiffLayout::Unified, DiffLayout::SideBySide] {
        let mut app = offline_app();
        app.active_tab = Tab::Diff;
        app.focused_pane = PaneFocus::Right;
        app.diff_layout = layout;
        app.diff.files = vec![make_diff_file("src/large_module.rs", false, Some(&patch))];
        let mut terminal = Terminal::new(TestBackend::new(140, 36)).expect("test terminal");
        terminal.draw(|frame| draw(frame, &app)).expect("init draw");

        *app.diff_projection_cache.borrow_mut() = None;
        reset_project_patch_lines_call_count();
        for _ in 0..100 {
            app.handle_key(key(KeyCode::Char('j')));
            terminal.draw(|frame| draw(frame, &app)).expect("draw");
        }
        assert_eq!(app.diff_focused_hunk, 0);
        assert_eq!(project_patch_lines_call_count(), 1);
    }
}
