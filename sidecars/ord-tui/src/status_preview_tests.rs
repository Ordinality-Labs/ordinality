//! Unit tests for the stacked debounced diff preview on `Tab::Status`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use crate::app::{App, PaneFocus, Tab, TabLoadState, SELECTION_DEBOUNCE};
use crate::app_status_preview::StatusDiffPreview;
use crate::client::{ClientError, OrdClient};
use crate::model::{DiffData, DiffFile, DiffSummary, StatusChange, StatusData};
use crate::ui::{draw, right_pane_lines_for_tab};
use crate::ui_status_preview::{
    split_status_right_pane, MIN_STATUS_PREVIEW_HEIGHT, MIN_STATUS_SUMMARY_HEIGHT,
};
use crate::worker::{CancelSlot, RequestKind, WorkerPayload, WorkerResponse};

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

fn sample_status(paths: &[&str]) -> StatusData {
    StatusData {
        working_copy: "wc_1234567890".to_owned(),
        working_copy_prefix: "wc_12345".to_owned(),
        parent: Some("parent_abcdef".to_owned()),
        changes: paths
            .iter()
            .map(|p| StatusChange {
                path: (*p).to_owned(),
                kind: "modified".to_owned(),
                line_endings: None,
            })
            .collect(),
        ..StatusData::default()
    }
}

fn sample_diff_for(path: &str, patch: Option<&str>, binary: bool) -> DiffData {
    DiffData {
        from: Some("parent_abcdef".to_owned()),
        to: "wc_1234567890".to_owned(),
        to_tree: None,
        files: vec![DiffFile {
            path: path.to_owned(),
            change: "modified".to_owned(),
            binary,
            insertions: (!binary).then_some(2),
            deletions: (!binary).then_some(1),
            old_path: None,
            patch: patch.map(str::to_owned),
        }],
        summary: DiffSummary {
            files: 1,
            insertions: if binary { 0 } else { 2 },
            deletions: if binary { 0 } else { 1 },
        },
    }
}

#[test]
fn debounce_scheduled_on_status_load_selection_change_and_filter_change() {
    let mut app = offline_app();
    app.selection_debounce = SELECTION_DEBOUNCE;

    // 1. Status load completion schedules a 120ms debounced preview for the first file.
    app.latest_tab_req[Tab::Status.index()] = Some(10);
    app.apply_worker_response(WorkerResponse {
        id: 10,
        payload: WorkerPayload::Status(Ok(sample_status(&["src/alpha.rs", "src/beta.rs"]))),
    });
    assert_eq!(app.tab_states[Tab::Status.index()], TabLoadState::Loaded);
    let (pending_path, due) = app
        .pending_status_preview_debounce
        .as_ref()
        .expect("status load must schedule debounced preview");
    assert_eq!(pending_path, "src/alpha.rs");
    assert!(due.saturating_duration_since(Instant::now()) <= SELECTION_DEBOUNCE);
    assert!(app.is_loading());
    assert!(app.is_status_preview_loading());

    // 2. Moving selection down schedules a debounced preview for src/beta.rs.
    app.select_list_index(1);
    assert_eq!(app.status_selected, 1);
    assert_eq!(
        app.pending_status_preview_debounce
            .as_ref()
            .map(|(p, _)| p.as_str()),
        Some("src/beta.rs")
    );

    // 3. Flushing debounced preview dispatches RequestKind::StatusPreview and records latest_status_preview_req.
    assert!(app.flush_debounced());
    assert!(app.pending_status_preview_debounce.is_none());
    let req_id = app
        .latest_status_preview_req
        .expect("flushing debounce must allocate a request id");

    // 4. Applying matching preview response loads the diff.
    let patch = "diff --ord a/src/beta.rs b/src/beta.rs\n--- a/src/beta.rs\n+++ b/src/beta.rs\n@@ -1 +1 @@\n-old_beta\n+new_beta\n";
    app.apply_worker_response(WorkerResponse {
        id: req_id,
        payload: WorkerPayload::StatusPreview {
            path: "src/beta.rs".to_owned(),
            result: Ok(sample_diff_for("src/beta.rs", Some(patch), false)),
        },
    });
    assert!(matches!(
        &app.status_preview,
        StatusDiffPreview::Loaded { path, .. } if path == "src/beta.rs"
    ));

    // 5. Filter that keeps the same selected file ("beta") does NOT clear or re-fetch.
    app.tab_filters[Tab::Status.index()] = "beta".to_owned();
    app.on_filter_changed();
    assert!(app.pending_status_preview_debounce.is_none());
    assert!(matches!(
        &app.status_preview,
        StatusDiffPreview::Loaded { path, .. } if path == "src/beta.rs"
    ));

    // 6. Filter that changes selected file to "alpha" schedules a new debounced fetch.
    app.tab_filters[Tab::Status.index()] = "alpha".to_owned();
    app.on_filter_changed();
    assert_eq!(
        app.pending_status_preview_debounce
            .as_ref()
            .map(|(p, _)| p.as_str()),
        Some("src/alpha.rs")
    );

    // 7. Filter that matches nothing clears pending debounce and sets preview to Idle.
    app.tab_filters[Tab::Status.index()] = "nonexistent".to_owned();
    app.on_filter_changed();
    assert!(app.pending_status_preview_debounce.is_none());
    assert!(matches!(app.status_preview, StatusDiffPreview::Idle));
}

#[test]
fn stale_and_mismatched_preview_responses_are_rejected() {
    let mut app = offline_app();
    app.status = sample_status(&["src/a.rs", "src/b.rs"]);

    // Request for src/a.rs (id 1), then user moves to src/b.rs (id 2).
    app.request_status_preview("src/a.rs".to_owned());
    let stale_id = app.latest_status_preview_req.unwrap();
    app.select_list_index(1);
    app.flush_debounced();
    let fresh_id = app.latest_status_preview_req.unwrap();
    assert!(fresh_id > stale_id);

    // Stale response for src/a.rs arrives late and must be discarded.
    app.apply_worker_response(WorkerResponse {
        id: stale_id,
        payload: WorkerPayload::StatusPreview {
            path: "src/a.rs".to_owned(),
            result: Ok(sample_diff_for(
                "src/a.rs",
                Some("@@ -1 +1 @@\n-stale_a\n+stale_a2\n"),
                false,
            )),
        },
    });
    assert!(
        !matches!(&app.status_preview, StatusDiffPreview::Loaded { .. }),
        "stale preview response must be discarded"
    );

    // Fresh response with wrong path is also discarded.
    app.apply_worker_response(WorkerResponse {
        id: fresh_id,
        payload: WorkerPayload::StatusPreview {
            path: "src/a.rs".to_owned(),
            result: Ok(sample_diff_for(
                "src/a.rs",
                Some("@@ -1 +1 @@\n-wrong\n+wrong2\n"),
                false,
            )),
        },
    });
    assert!(!matches!(
        &app.status_preview,
        StatusDiffPreview::Loaded { .. }
    ));

    // Fresh response for src/b.rs is applied.
    app.apply_worker_response(WorkerResponse {
        id: fresh_id,
        payload: WorkerPayload::StatusPreview {
            path: "src/b.rs".to_owned(),
            result: Ok(sample_diff_for(
                "src/b.rs",
                Some("@@ -1 +1 @@\n-old_b\n+new_b\n"),
                false,
            )),
        },
    });
    assert!(matches!(
        &app.status_preview,
        StatusDiffPreview::Loaded { path, .. } if path == "src/b.rs"
    ));
}

#[test]
fn cancellation_slot_is_isolated_from_diff_and_enter_esc_drilldown_preserved() {
    assert_eq!(
        RequestKind::StatusPreview {
            path: "a.rs".to_owned()
        }
        .cancel_slot(),
        CancelSlot::StatusPreview
    );
    assert_ne!(CancelSlot::StatusPreview, CancelSlot::Diff);
    assert_ne!(CancelSlot::StatusPreview, CancelSlot::Status);

    let mut app = offline_app();
    app.tab_states[Tab::Status.index()] = TabLoadState::Loaded;
    app.status = sample_status(&["src/one.rs", "src/two.rs"]);
    app.select_list_index(1);
    app.flush_debounced();
    let preview_id = app.latest_status_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id: preview_id,
        payload: WorkerPayload::StatusPreview {
            path: "src/two.rs".to_owned(),
            result: Ok(sample_diff_for(
                "src/two.rs",
                Some("@@ -1 +1 @@\n-before\n+after\n"),
                false,
            )),
        },
    });

    // Press Enter on Status -> drills down to Tab::Diff for src/two.rs.
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(app.diff_return_tab, Some(Tab::Status));
    assert_eq!(app.diff_target_label, "working copy: src/two.rs");

    // Simulate Tab::Diff loading its own DiffData.
    let diff_req = app.latest_tab_req[Tab::Diff.index()].unwrap();
    app.apply_worker_response(WorkerResponse {
        id: diff_req,
        payload: WorkerPayload::Diff {
            label: "working copy: src/two.rs".to_owned(),
            result: Ok(sample_diff_for(
                "src/two.rs",
                Some("@@ -1 +1 @@\n-diff_tab_old\n+diff_tab_new\n"),
                false,
            )),
        },
    });
    assert_eq!(app.diff.files.len(), 1);

    // Press Esc -> returns to Tab::Status with selection intact and Tab::Diff state preserved.
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Status);
    assert_eq!(app.status_selected, 1);
    assert_eq!(app.diff.files.len(), 1);
    assert_eq!(app.diff.files[0].path, "src/two.rs");
}

#[test]
fn refresh_and_write_mutation_invalidation_clear_cached_status_preview() {
    let mut app = offline_app();
    app.status = sample_status(&["src/main.rs"]);
    app.request_status_preview("src/main.rs".to_owned());
    let id = app.latest_status_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id,
        payload: WorkerPayload::StatusPreview {
            path: "src/main.rs".to_owned(),
            result: Ok(sample_diff_for(
                "src/main.rs",
                Some("@@ -1 +1 @@\n-old\n+new\n"),
                false,
            )),
        },
    });
    assert!(matches!(
        app.status_preview,
        StatusDiffPreview::Loaded { .. }
    ));

    // Refreshing Tab::Status invalidates cached preview.
    app.refresh_tab(Tab::Status);
    assert!(matches!(app.status_preview, StatusDiffPreview::Idle));
    assert!(app.latest_status_preview_req.is_none());
    assert!(app.pending_status_preview_debounce.is_none());

    // Re-populate and verify invalidate_and_refresh_active (write mutation completion) invalidates it.
    app.request_status_preview("src/main.rs".to_owned());
    let id2 = app.latest_status_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id: id2,
        payload: WorkerPayload::StatusPreview {
            path: "src/main.rs".to_owned(),
            result: Ok(sample_diff_for(
                "src/main.rs",
                Some("@@ -1 +1 @@\n-old\n+new\n"),
                false,
            )),
        },
    });
    app.invalidate_and_refresh_active();
    assert!(matches!(app.status_preview, StatusDiffPreview::Idle));
    assert!(app.latest_status_preview_req.is_none());
}

#[test]
fn renders_stacked_unified_diff_fallback_states_and_sanitizes_untrusted_text() {
    let mut app = offline_app();

    // 1. Clean working copy renders full Repository Summary without a Diff Preview frame.
    app.status = sample_status(&[]);
    let clean_screen = render_text(&app, 100, 24);
    assert!(clean_screen.contains("Repository Summary"));
    assert!(!clean_screen.contains("Diff Preview"));

    // 2. Dirty working copy with loaded unified diff renders compact summary + syntax-highlighted diff.
    app.status = sample_status(&["src/lib.rs"]);
    app.status.warnings = vec!["dirty submodule".to_owned()];
    app.request_status_preview("src/lib.rs".to_owned());
    let loading_screen = render_text(&app, 100, 24);
    assert!(loading_screen.contains("Repository Summary"));
    assert!(loading_screen.contains("Diff Preview: src/lib.rs"));
    assert!(loading_screen.contains("Loading diff preview for src/lib.rs..."));
    assert!(loading_screen.contains("Warnings (1): dirty submodule"));

    let id = app.latest_status_preview_req.unwrap();
    let patch = "diff --ord a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,2 @@\n-let old_val = 1;\n+let new_val = 2;\n";
    app.apply_worker_response(WorkerResponse {
        id,
        payload: WorkerPayload::StatusPreview {
            path: "src/lib.rs".to_owned(),
            result: Ok(sample_diff_for("src/lib.rs", Some(patch), false)),
        },
    });
    let diff_screen = render_text(&app, 100, 24);
    assert!(diff_screen.contains("Repository Summary"));
    assert!(diff_screen.contains("Diff Preview: src/lib.rs"));
    assert!(diff_screen.contains("old_val"));
    assert!(diff_screen.contains("new_val"));

    // 3. Binary file fallback.
    app.request_status_preview("src/lib.rs".to_owned());
    let id = app.latest_status_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id,
        payload: WorkerPayload::StatusPreview {
            path: "src/lib.rs".to_owned(),
            result: Ok(sample_diff_for("src/lib.rs", None, true)),
        },
    });
    assert!(render_text(&app, 100, 24).contains("Binary file changed (src/lib.rs)"));

    // 4. Empty patch fallback.
    app.request_status_preview("src/lib.rs".to_owned());
    let id = app.latest_status_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id,
        payload: WorkerPayload::StatusPreview {
            path: "src/lib.rs".to_owned(),
            result: Ok(sample_diff_for("src/lib.rs", Some("   \n"), false)),
        },
    });
    assert!(render_text(&app, 100, 24).contains("No textual diff for src/lib.rs (empty patch)."));

    // 5. Error state with ANSI escape injection is sanitized.
    app.request_status_preview("src/lib.rs".to_owned());
    let id = app.latest_status_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id,
        payload: WorkerPayload::StatusPreview {
            path: "src/lib.rs".to_owned(),
            result: Err(ClientError::Protocol {
                command: "diff".to_owned(),
                detail: "boom \x1b[31mred\x1b[0m".to_owned(),
            }),
        },
    });
    let err_screen = render_text(&app, 100, 24);
    assert!(err_screen.contains("Diff preview failed for src/lib.rs:"));
    assert!(!err_screen.contains('\x1b'));
}

#[test]
fn short_and_narrow_viewports_clamp_summary_or_collapse_preview_cleanly() {
    let mut app = offline_app();
    app.status = sample_status(&["src/main.rs"]);
    app.status.warnings = (0..10).map(|i| format!("warning {i}")).collect();
    app.request_status_preview("src/main.rs".to_owned());
    let id = app.latest_status_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id,
        payload: WorkerPayload::StatusPreview {
            path: "src/main.rs".to_owned(),
            result: Ok(sample_diff_for(
                "src/main.rs",
                Some("@@ -1 +1 @@\n-narrow_old\n+narrow_new\n"),
                false,
            )),
        },
    });

    // Helper math: height < MIN_SUMMARY + MIN_PREVIEW collapses to None.
    assert!(split_status_right_pane(
        ratatui::layout::Rect::new(
            0,
            0,
            60,
            MIN_STATUS_SUMMARY_HEIGHT + MIN_STATUS_PREVIEW_HEIGHT - 1
        ),
        4
    )
    .is_none());

    // Helper math: height >= 8 guarantees preview gets at least MIN_STATUS_PREVIEW_HEIGHT.
    let [sum, prev] = split_status_right_pane(ratatui::layout::Rect::new(0, 0, 60, 10), 20)
        .expect("height 10 must split");
    assert!(sum.height >= MIN_STATUS_SUMMARY_HEIGHT);
    assert!(prev.height >= MIN_STATUS_PREVIEW_HEIGHT);

    // Very short terminal (height 9 -> body height 6 < 8) collapses preview cleanly without panicking.
    let short_screen = render_text(&app, 80, 9);
    assert!(short_screen.contains("Repository Summary"));
    assert!(!short_screen.contains("Diff Preview"));

    // Narrow terminal (width 44, height 18) renders both panes without panicking.
    let narrow_screen = render_text(&app, 44, 18);
    assert!(narrow_screen.contains("Repository Summary"));
    assert!(narrow_screen.contains("Diff Preview"));
}

#[test]
fn right_pane_scrolling_horizontal_pan_and_pane_search_align_with_status_preview() {
    let mut app = offline_app();
    app.status = sample_status(&["src/long.rs"]);
    let mut patch = String::from(
        "diff --ord a/src/long.rs b/src/long.rs\n--- a/src/long.rs\n+++ b/src/long.rs\n@@ -1,30 +1,30 @@\n",
    );
    for i in 0..30 {
        if i == 25 {
            patch.push_str("+let target_symbol = \"found_in_status_preview\";\n");
        } else {
            patch.push_str(&format!("+let line_{i} = {i};\n"));
        }
    }
    app.request_status_preview("src/long.rs".to_owned());
    let id = app.latest_status_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id,
        payload: WorkerPayload::StatusPreview {
            path: "src/long.rs".to_owned(),
            result: Ok(sample_diff_for("src/long.rs", Some(&patch), false)),
        },
    });

    // Draw once to populate layout cache and verify right_pane_lines_for_tab matches preview.
    let _ = render_text(&app, 100, 22);
    let lines = right_pane_lines_for_tab(&app, Tab::Status);
    assert!(lines.len() >= 30);

    // Focus right pane, scroll vertically and horizontally.
    app.focused_pane = PaneFocus::Right;
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.status_scroll, 1);
    app.handle_key(key(KeyCode::Char('l')));
    assert_eq!(app.status_hscroll, 4);
    app.handle_key(key(KeyCode::Home));
    assert_eq!(app.status_hscroll, 0);

    // Search for `target_symbol` inside the preview.
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "target_symbol".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.pane_search(Tab::Status).matches.len(), 1);
    assert!(app.status_scroll > 0, "search must scroll preview to match");
    let screen = render_text(&app, 100, 22);
    assert!(screen.contains("/target_symbol [1/1]"));
    assert!(screen.contains("target_symbol"));

    // Sanity check debounce flush timing with zero-duration deadline.
    app.selection_debounce = Duration::ZERO;
    app.status = sample_status(&["src/long.rs", "src/other.rs"]);
    app.select_list_index(1);
    assert!(app.flush_due_status_preview_debounce(Instant::now()));
}

#[cfg(unix)]
#[test]
fn real_worker_pool_debounces_rapid_status_navigation_to_single_diff_subprocess() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!(
        "ord-tui-status-preview-worker-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let log_file = base.join("calls.log");
    let stub = base.join("ord-stub.sh");
    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
sub=""
path=""
for arg in "$@"; do
  case "$arg" in
    status|diff) sub="$arg" ;;
    *.rs) path="$arg" ;;
  esac
done
case "$sub" in
  status)
    printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"wc1234","working_copy_prefix":"wc12","parent":"p0","changes":[{{"path":"f0.rs","kind":"modified"}},{{"path":"f1.rs","kind":"modified"}},{{"path":"f2.rs","kind":"modified"}},{{"path":"f3.rs","kind":"modified"}},{{"path":"f4.rs","kind":"modified"}}],"conflicts":[],"rescues":[],"warnings":[]}}}}'
    exit 0
    ;;
  diff)
    printf '%s\n' "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"diff\",\"ok\":true,\"data\":{{\"from\":\"p0\",\"to\":\"wc1234\",\"files\":[{{\"path\":\"$path\",\"change\":\"modified\",\"binary\":false,\"insertions\":1,\"deletions\":1,\"patch\":\"diff --ord a/$path b/$path\\n--- a/$path\\n+++ b/$path\\n@@ -1 +1 @@\\n-old_$path\\n+new_$path\\n\"}}],\"summary\":{{\"files\":1,\"insertions\":1,\"deletions\":1}}}}}}"
    exit 0
    ;;
esac
exit 1
"#,
        log = log_file.display()
    );
    fs::write(&stub, script).expect("write stub");
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).expect("chmod stub");

    let read_diff_calls = || -> Vec<String> {
        fs::read_to_string(&log_file)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains("diff"))
            .map(str::to_owned)
            .collect()
    };

    let client = OrdClient::new(stub, base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.status.changes.len(), 5);
    assert_eq!(read_diff_calls().len(), 1);
    assert!(read_diff_calls()[0].contains("f0.rs"));

    // Rapid 4x Down within the 120ms debounce window must not spawn intermediate diffs.
    for _ in 0..4 {
        app.handle_key(key(KeyCode::Down));
    }
    assert_eq!(app.status_selected, 4);
    assert!(app.is_status_preview_loading());
    assert!(!app.poll_worker());
    assert_eq!(read_diff_calls().len(), 1);

    // Wait past the 120ms debounce window, poll, and wait for the single final diff.
    std::thread::sleep(SELECTION_DEBOUNCE + Duration::from_millis(40));
    assert!(app.poll_worker());
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    let calls = read_diff_calls();
    assert_eq!(
        calls.len(),
        2,
        "expected initial f0.rs diff + single debounced f4.rs diff, got: {calls:?}"
    );
    assert!(calls[1].contains("f4.rs"));
    let screen = render_text(&app, 100, 24);
    assert!(screen.contains("Diff Preview: f4.rs"));
    assert!(
        screen.contains("new_f4.rs"),
        "expected new_f4.rs in screen; preview={:?}\nscreen:\n{screen}",
        app.status_preview
    );

    app.shutdown();
    let _ = fs::remove_dir_all(&base);
}
