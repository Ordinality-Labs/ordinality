//! Unit tests for stacked Entry Metadata and debounced interdiff preview on `Tab::Evolog`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use crate::app::{App, PaneFocus, Tab, TabLoadState, SELECTION_DEBOUNCE};
use crate::app_evolog_preview::EvologDiffPreview;
use crate::client::{ClientError, OrdClient};
use crate::model::{DiffData, DiffFile, DiffSummary, EvologData, EvologEntry};
use crate::ui::{draw, right_pane_lines_for_tab};
use crate::ui_evolog_preview::{
    split_evolog_right_pane, MIN_EVOLOG_METADATA_HEIGHT, MIN_EVOLOG_PREVIEW_HEIGHT,
};
use crate::worker::{CancelSlot, RequestKind, WorkerPayload, WorkerResponse};

fn offline_app() -> App {
    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    let mut app = App::new_offline(client, None);
    app.active_tab = Tab::Evolog;
    app.tab_states[Tab::Evolog.index()] = TabLoadState::Loaded;
    app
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

fn sample_evolog_entry(
    change_id: &str,
    revision: &str,
    op: Option<(&str, &str)>,
    predecessors: &[&str],
    tags: &[&str],
    description: &str,
    is_working_copy: bool,
) -> EvologEntry {
    EvologEntry {
        change_id: change_id.to_owned(),
        revision: revision.to_owned(),
        timestamp: "2027-01-02T08:00:00Z".to_owned(),
        signer: "alice@example.com".to_owned(),
        op_id: op.map(|(id, _)| id.to_owned()),
        op_type: op.map(|(_, ty)| ty.to_owned()),
        tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        description: description.to_owned(),
        predecessors: predecessors.iter().map(|p| (*p).to_owned()).collect(),
        is_working_copy,
    }
}

fn sample_evolog() -> EvologData {
    EvologData {
        revision: "rev_newest_111122223333".to_owned(),
        entries: vec![
            sample_evolog_entry(
                "chg_alpha_000011112222",
                "rev_newest_111122223333",
                Some(("op_aaaa111122223333", "describe")),
                &["rev_prev_444455556666"],
                &["v1.0", "reviewed"],
                "First line summary\nSecond line detail\nThird line rationale",
                true,
            ),
            sample_evolog_entry(
                "chg_alpha_000011112222",
                "rev_prev_444455556666",
                Some(("op_bbbb444455556666", "commit")),
                &[],
                &[],
                "Initial snapshot",
                false,
            ),
        ],
    }
}

fn sample_multi_file_diff(from: Option<&str>, to: &str) -> DiffData {
    DiffData {
        from: from.map(str::to_owned),
        to: to.to_owned(),
        to_tree: None,
        files: vec![
            DiffFile {
                path: "src/engine.rs".to_owned(),
                change: "modified".to_owned(),
                binary: false,
                insertions: Some(2),
                deletions: Some(1),
                old_path: None,
                patch: Some(
                    "diff --ord a/src/engine.rs b/src/engine.rs\n--- a/src/engine.rs\n+++ b/src/engine.rs\n@@ -1,2 +1,3 @@\n-let old_engine = 1;\n+let new_engine = 2;\n+let extra_line = 3;\n"
                        .to_owned(),
                ),
            },
            DiffFile {
                path: "assets/icon.png".to_owned(),
                change: "added".to_owned(),
                binary: true,
                insertions: None,
                deletions: None,
                old_path: None,
                patch: None,
            },
            DiffFile {
                path: "docs/empty.md".to_owned(),
                change: "modified".to_owned(),
                binary: false,
                insertions: Some(0),
                deletions: Some(0),
                old_path: None,
                patch: Some("   \n".to_owned()),
            },
        ],
        summary: DiffSummary {
            files: 3,
            insertions: 2,
            deletions: 1,
        },
    }
}

#[test]
fn evolog_is_split_with_focus_toggle_and_mouse_hit_testing() {
    assert!(Tab::Evolog.is_split());

    let mut app = offline_app();
    app.evolog = sample_evolog();
    assert_eq!(app.focused_pane, PaneFocus::Left);

    let screen = render_text(&app, 120, 30);
    assert!(screen.contains("Evolution Log (@)"));
    assert!(screen.contains("Entry Metadata"));
    assert!(screen.contains("Interdiff Preview:"));

    let (left_pane, right_pane) = {
        let layout = app.mouse.layout.borrow();
        (
            layout.left_pane.expect("left pane recorded"),
            layout.right_pane.expect("right pane recorded"),
        )
    };
    assert!(right_pane.x >= left_pane.x + left_pane.width);

    // Tab toggles focus between left and right panes.
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Right);
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Left);

    // Clicking in right pane focuses right pane; clicking in left pane focuses left pane.
    let click_right = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: right_pane.x + 2,
        row: right_pane.y + 2,
        modifiers: KeyModifiers::NONE,
    };
    app.handle_mouse(click_right);
    assert_eq!(app.focused_pane, PaneFocus::Right);

    let click_left = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: left_pane.x + 2,
        row: left_pane.y + 1,
        modifiers: KeyModifiers::NONE,
    };
    app.handle_mouse(click_left);
    assert_eq!(app.focused_pane, PaneFocus::Left);
}

#[test]
fn renders_full_metadata_and_sanitizes_control_and_bidi_characters() {
    let mut app = offline_app();
    app.evolog = EvologData {
        revision: "rev_1".to_owned(),
        entries: vec![sample_evolog_entry(
            "chg_full_1234567890abcdef",
            "rev_full_fedcba0987654321",
            Some(("op_full_aabbccddeeff0011", "rebase\x1b[31m")),
            &["pred_full_998877665544\u{202e}evil"],
            &["release-\x1b[32m1\x1b[0m", "tag\u{202e}two"],
            "Line one \x1b[31mred\x1b[0m\nLine two \u{202e}bidi\nLine three clean",
            true,
        )],
    };

    let screen = render_text(&app, 140, 32);
    assert!(screen.contains("chg_full_1234567890abcdef"));
    assert!(screen.contains("rev_full_fedcba0987654321"));
    assert!(screen.contains("op_full_aabbccddeeff0011"));
    assert!(screen.contains("[@ working copy]"));
    assert!(screen.contains("pred_full_998877665544\\xe2\\x80\\xae"));
    assert!(screen.contains("release-\\x1b[32m1\\x1b[0m"));
    assert!(screen.contains("Line one \\x1b[31mred\\x1b[0m"));
    assert!(screen.contains("Line two \\xe2\\x80\\xaebidi"));
    assert!(screen.contains("Line three clean"));
    assert!(!screen.contains('\x1b'), "ANSI escape must be escaped");
    assert!(
        !screen.contains('\u{202e}'),
        "Bidi override must be escaped"
    );
}

#[test]
fn debounce_scheduled_on_evolog_load_selection_change_and_filter_change() {
    let mut app = offline_app();
    app.selection_debounce = SELECTION_DEBOUNCE;

    // 1. Evolog load completion schedules debounced interdiff preview for entry 0.
    app.latest_tab_req[Tab::Evolog.index()] = Some(10);
    app.apply_worker_response(WorkerResponse {
        id: 10,
        payload: WorkerPayload::Evolog {
            target: "@".to_owned(),
            result: Ok(sample_evolog()),
        },
    });
    assert_eq!(app.tab_states[Tab::Evolog.index()], TabLoadState::Loaded);
    let (rev, pred, due) = app
        .pending_evolog_preview_debounce
        .as_ref()
        .expect("evolog load must schedule debounced preview");
    assert_eq!(rev, "rev_newest_111122223333");
    assert_eq!(pred.as_deref(), Some("rev_prev_444455556666"));
    assert!(due.saturating_duration_since(Instant::now()) <= SELECTION_DEBOUNCE);
    assert!(app.is_loading());
    assert!(app.is_evolog_preview_loading());

    // 2. Moving selection down schedules a debounced single-revision preview for entry 1 (no predecessor).
    app.select_list_index(1);
    assert_eq!(app.evolog_selected, 1);
    let (rev2, pred2, _) = app
        .pending_evolog_preview_debounce
        .as_ref()
        .expect("selection change must reschedule debounce");
    assert_eq!(rev2, "rev_prev_444455556666");
    assert!(pred2.is_none());

    // 3. Flushing debounce dispatches RequestKind::EvologPreview.
    assert!(app.flush_debounced());
    assert!(app.pending_evolog_preview_debounce.is_none());
    let req_id = app
        .latest_evolog_preview_req
        .expect("flushing debounce must allocate a request id");

    // 4. Applying matching response loads the diff.
    app.apply_worker_response(WorkerResponse {
        id: req_id,
        payload: WorkerPayload::EvologPreview {
            revision: "rev_prev_444455556666".to_owned(),
            predecessor: None,
            result: Ok(sample_multi_file_diff(None, "rev_prev_444455556666")),
        },
    });
    assert!(matches!(
        &app.evolog_preview,
        EvologDiffPreview::Loaded { revision, predecessor: None, .. }
            if revision == "rev_prev_444455556666"
    ));

    // 5. Filter that keeps the same selected entry does NOT re-fetch.
    app.tab_filters[Tab::Evolog.index()] = "initial".to_owned();
    app.on_filter_changed();
    assert!(app.pending_evolog_preview_debounce.is_none());
    assert!(matches!(
        &app.evolog_preview,
        EvologDiffPreview::Loaded { revision, .. } if revision == "rev_prev_444455556666"
    ));

    // 6. Filter that changes selected entry to "describe" schedules a new debounced fetch.
    app.tab_filters[Tab::Evolog.index()] = "describe".to_owned();
    app.on_filter_changed();
    assert_eq!(
        app.pending_evolog_preview_debounce
            .as_ref()
            .map(|(r, p, _)| (r.as_str(), p.as_deref())),
        Some(("rev_newest_111122223333", Some("rev_prev_444455556666")))
    );

    // 7. Filter that matches nothing clears pending debounce and sets preview to Idle.
    app.tab_filters[Tab::Evolog.index()] = "nonexistent-entry".to_owned();
    app.on_filter_changed();
    assert!(app.pending_evolog_preview_debounce.is_none());
    assert!(matches!(app.evolog_preview, EvologDiffPreview::Idle));
}

#[test]
fn stale_and_mismatched_evolog_preview_responses_are_rejected() {
    let mut app = offline_app();
    app.evolog = sample_evolog();

    app.request_evolog_preview(
        "rev_newest_111122223333".to_owned(),
        Some("rev_prev_444455556666".to_owned()),
    );
    let stale_id = app.latest_evolog_preview_req.unwrap();
    app.select_list_index(1);
    app.flush_debounced();
    let fresh_id = app.latest_evolog_preview_req.unwrap();
    assert!(fresh_id > stale_id);

    // Stale response arrives late and is discarded.
    app.apply_worker_response(WorkerResponse {
        id: stale_id,
        payload: WorkerPayload::EvologPreview {
            revision: "rev_newest_111122223333".to_owned(),
            predecessor: Some("rev_prev_444455556666".to_owned()),
            result: Ok(sample_multi_file_diff(
                Some("rev_prev_444455556666"),
                "rev_newest_111122223333",
            )),
        },
    });
    assert!(!matches!(
        &app.evolog_preview,
        EvologDiffPreview::Loaded { .. }
    ));

    // Fresh id with mismatched revision is also discarded.
    app.apply_worker_response(WorkerResponse {
        id: fresh_id,
        payload: WorkerPayload::EvologPreview {
            revision: "rev_wrong".to_owned(),
            predecessor: None,
            result: Ok(sample_multi_file_diff(None, "rev_wrong")),
        },
    });
    assert!(!matches!(
        &app.evolog_preview,
        EvologDiffPreview::Loaded { .. }
    ));

    // Matching fresh response is applied.
    app.apply_worker_response(WorkerResponse {
        id: fresh_id,
        payload: WorkerPayload::EvologPreview {
            revision: "rev_prev_444455556666".to_owned(),
            predecessor: None,
            result: Ok(sample_multi_file_diff(None, "rev_prev_444455556666")),
        },
    });
    assert!(matches!(
        &app.evolog_preview,
        EvologDiffPreview::Loaded { revision, .. } if revision == "rev_prev_444455556666"
    ));
}

#[test]
fn cancel_slot_isolation_and_enter_esc_drilldown_preserved() {
    assert_eq!(
        RequestKind::EvologPreview {
            revision: "r2".to_owned(),
            predecessor: Some("r1".to_owned()),
        }
        .cancel_slot(),
        CancelSlot::EvologPreview
    );
    assert_ne!(CancelSlot::EvologPreview, CancelSlot::Diff);
    assert_ne!(CancelSlot::EvologPreview, CancelSlot::Evolog);

    let mut app = offline_app();
    app.evolog = sample_evolog();
    app.select_list_index(1);
    app.flush_debounced();
    let preview_id = app.latest_evolog_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id: preview_id,
        payload: WorkerPayload::EvologPreview {
            revision: "rev_prev_444455556666".to_owned(),
            predecessor: None,
            result: Ok(sample_multi_file_diff(None, "rev_prev_444455556666")),
        },
    });

    // Press Enter on Evolog -> drills down to Tab::Diff.
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(app.diff_return_tab, Some(Tab::Evolog));

    // Press Esc -> returns to Tab::Evolog with selection intact.
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Evolog);
    assert_eq!(app.evolog_selected, 1);

    // Refresh invalidates cached preview.
    app.refresh_tab(Tab::Evolog);
    assert!(matches!(app.evolog_preview, EvologDiffPreview::Idle));
    assert!(app.latest_evolog_preview_req.is_none());
}

#[test]
fn renders_multi_file_interdiff_states_and_sanitizes_errors() {
    let mut app = offline_app();
    app.evolog = sample_evolog();

    // Loading state.
    app.request_evolog_preview(
        "rev_newest_111122223333".to_owned(),
        Some("rev_prev_444455556666".to_owned()),
    );
    let loading_screen = render_text(&app, 120, 32);
    assert!(loading_screen.contains("Loading interdiff preview for"));

    // Loaded multi-file diff with patch, binary file, and empty patch.
    let id = app.latest_evolog_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id,
        payload: WorkerPayload::EvologPreview {
            revision: "rev_newest_111122223333".to_owned(),
            predecessor: Some("rev_prev_444455556666".to_owned()),
            result: Ok(sample_multi_file_diff(
                Some("rev_prev_444455556666"),
                "rev_newest_111122223333",
            )),
        },
    });
    let screen = render_text(&app, 120, 36);
    assert!(screen.contains("src/engine.rs"));
    assert!(screen.contains("old_engine"));
    assert!(screen.contains("new_engine"));
    assert!(screen.contains("Binary file changed (assets/icon.png)"));
    assert!(screen.contains("No textual diff for docs/empty.md (empty patch)."));

    // Empty files diff.
    app.request_evolog_preview(
        "rev_newest_111122223333".to_owned(),
        Some("rev_prev_444455556666".to_owned()),
    );
    let id2 = app.latest_evolog_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id: id2,
        payload: WorkerPayload::EvologPreview {
            revision: "rev_newest_111122223333".to_owned(),
            predecessor: Some("rev_prev_444455556666".to_owned()),
            result: Ok(DiffData::default()),
        },
    });
    let empty_screen = render_text(&app, 120, 30);
    assert!(empty_screen.contains("No file changes in"));

    // Error state with ANSI escape injection is sanitized.
    app.request_evolog_preview(
        "rev_newest_111122223333".to_owned(),
        Some("rev_prev_444455556666".to_owned()),
    );
    let id3 = app.latest_evolog_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id: id3,
        payload: WorkerPayload::EvologPreview {
            revision: "rev_newest_111122223333".to_owned(),
            predecessor: Some("rev_prev_444455556666".to_owned()),
            result: Err(ClientError::Protocol {
                command: "diff".to_owned(),
                detail: "interdiff failed \x1b[31mboom\x1b[0m".to_owned(),
            }),
        },
    });
    let err_screen = render_text(&app, 120, 30);
    assert!(err_screen.contains("Interdiff preview failed for"));
    assert!(!err_screen.contains('\x1b'));
}

#[test]
fn short_terminal_collapses_cleanly_to_scrollable_metadata() {
    let mut app = offline_app();
    app.evolog = sample_evolog();
    app.request_evolog_preview(
        "rev_newest_111122223333".to_owned(),
        Some("rev_prev_444455556666".to_owned()),
    );
    let id = app.latest_evolog_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id,
        payload: WorkerPayload::EvologPreview {
            revision: "rev_newest_111122223333".to_owned(),
            predecessor: Some("rev_prev_444455556666".to_owned()),
            result: Ok(sample_multi_file_diff(
                Some("rev_prev_444455556666"),
                "rev_newest_111122223333",
            )),
        },
    });

    assert!(split_evolog_right_pane(
        ratatui::layout::Rect::new(
            0,
            0,
            60,
            MIN_EVOLOG_METADATA_HEIGHT + MIN_EVOLOG_PREVIEW_HEIGHT - 1
        ),
        6
    )
    .is_none());

    let [meta, prev] = split_evolog_right_pane(ratatui::layout::Rect::new(0, 0, 60, 12), 20)
        .expect("height 12 must split");
    assert!(meta.height >= MIN_EVOLOG_METADATA_HEIGHT);
    assert!(prev.height >= MIN_EVOLOG_PREVIEW_HEIGHT);

    // Very short terminal (height 12 -> body height 6 < 9) collapses preview cleanly.
    let short_screen = render_text(&app, 100, 12);
    assert!(short_screen.contains("Entry Metadata"));
    assert!(!short_screen.contains("Interdiff Preview"));
    assert!(!app.evolog_uses_preview_pane());

    // Scrolling right pane still works on collapsed metadata view.
    app.focused_pane = PaneFocus::Right;
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.evolog_scroll, 1);
}

#[test]
fn right_pane_scroll_hscroll_wrap_and_pane_search_align_with_evolog_preview() {
    let mut app = offline_app();
    app.evolog = sample_evolog();
    let mut patch = String::from(
        "diff --ord a/src/long.rs b/src/long.rs\n--- a/src/long.rs\n+++ b/src/long.rs\n@@ -1,30 +1,30 @@\n",
    );
    for i in 0..30 {
        if i == 24 {
            patch.push_str("+let evolog_needle = \"found_in_evolog_interdiff\";\n");
        } else {
            patch.push_str(&format!("+let iter_line_{i} = {i};\n"));
        }
    }
    app.request_evolog_preview(
        "rev_newest_111122223333".to_owned(),
        Some("rev_prev_444455556666".to_owned()),
    );
    let id = app.latest_evolog_preview_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id,
        payload: WorkerPayload::EvologPreview {
            revision: "rev_newest_111122223333".to_owned(),
            predecessor: Some("rev_prev_444455556666".to_owned()),
            result: Ok(DiffData {
                from: Some("rev_prev_444455556666".to_owned()),
                to: "rev_newest_111122223333".to_owned(),
                to_tree: None,
                files: vec![DiffFile {
                    path: "src/long.rs".to_owned(),
                    change: "modified".to_owned(),
                    binary: false,
                    insertions: Some(30),
                    deletions: Some(0),
                    old_path: None,
                    patch: Some(patch),
                }],
                summary: DiffSummary {
                    files: 1,
                    insertions: 30,
                    deletions: 0,
                },
            }),
        },
    });

    let _ = render_text(&app, 120, 26);
    let lines = right_pane_lines_for_tab(&app, Tab::Evolog);
    assert!(lines.len() >= 30);

    app.focused_pane = PaneFocus::Right;
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.evolog_scroll, 1);
    app.handle_key(key(KeyCode::Char('l')));
    assert_eq!(app.evolog_hscroll, 4);
    app.handle_key(key(KeyCode::Home));
    assert_eq!(app.evolog_hscroll, 0);

    // Toggle wrap_code works and keeps search aligned.
    app.handle_key(key(KeyCode::Char('W')));
    assert!(app.wrap_code);
    app.handle_key(key(KeyCode::Char('W')));
    assert!(!app.wrap_code);

    // Search for `evolog_needle` inside the interdiff preview.
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "evolog_needle".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.pane_search(Tab::Evolog).matches.len(), 1);
    assert!(app.evolog_scroll > 0, "search must scroll preview to match");
    let screen = render_text(&app, 120, 26);
    assert!(screen.contains("/evolog_needle [1/1]"));
    assert!(screen.contains("evolog_needle"));

    // Zero-duration debounce flush timing check.
    app.selection_debounce = Duration::ZERO;
    app.select_list_index(1);
    assert!(app.flush_due_evolog_preview_debounce(Instant::now()));
}

#[cfg(unix)]
#[test]
fn real_worker_pool_debounces_rapid_evolog_navigation_to_single_interdiff_subprocess() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!(
        "ord-tui-evolog-preview-worker-{}",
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
from_rev=""
to_rev=""
single_rev=""
prev=""
for arg in "$@"; do
  case "$prev" in
    --from) from_rev="$arg" ;;
    --to) to_rev="$arg" ;;
    -r) single_rev="$arg" ;;
  esac
  case "$arg" in
    status|evolog|diff) sub="$arg" ;;
  esac
  prev="$arg"
done
case "$sub" in
  status)
    printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"wc1234","working_copy_prefix":"wc12","parent":"p0","changes":[],"conflicts":[],"rescues":[],"warnings":[]}}}}'
    exit 0
    ;;
  evolog)
    printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"evolog","ok":true,"data":{{"revision":"rev3","entries":[{{"change_id":"chg1","revision":"rev3","timestamp":"2027-01-02T03:00:00Z","signer":"alice","op_id":"op3","op_type":"describe","tags":["latest"],"description":"v3","predecessors":["rev2"],"is_working_copy":true}},{{"change_id":"chg1","revision":"rev2","timestamp":"2027-01-02T02:00:00Z","signer":"alice","op_id":"op2","op_type":"save","tags":[],"description":"v2","predecessors":["rev1"],"is_working_copy":false}},{{"change_id":"chg1","revision":"rev1","timestamp":"2027-01-02T01:00:00Z","signer":"alice","op_id":"op1","op_type":"commit","tags":[],"description":"v1","predecessors":[],"is_working_copy":false}}]}}}}'
    exit 0
    ;;
  diff)
    target="${{to_rev:-$single_rev}}"
    printf '%s\n' "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"diff\",\"ok\":true,\"data\":{{\"from\":\"$from_rev\",\"to\":\"$target\",\"files\":[{{\"path\":\"src/$target.rs\",\"change\":\"modified\",\"binary\":false,\"insertions\":1,\"deletions\":1,\"patch\":\"diff --ord a/src/$target.rs b/src/$target.rs\\n--- a/src/$target.rs\\n+++ b/src/$target.rs\\n@@ -1 +1 @@\\n-old_$target\\n+new_$target\\n\"}}],\"summary\":{{\"files\":1,\"insertions\":1,\"deletions\":1}}}}}}"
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

    app.select_tab(Tab::Evolog);
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.evolog.entries.len(), 3);
    assert_eq!(read_diff_calls().len(), 1);
    assert!(read_diff_calls()[0].contains("--from rev2 --to rev3"));

    // Rapid 2x Down within debounce window skips intermediate rev2 and fetches single rev1 via `-r rev1`.
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Down));
    assert_eq!(app.evolog_selected, 2);
    assert!(app.is_evolog_preview_loading());
    assert!(!app.poll_worker());
    assert_eq!(read_diff_calls().len(), 1);

    std::thread::sleep(SELECTION_DEBOUNCE + Duration::from_millis(40));
    assert!(app.poll_worker());
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    let calls = read_diff_calls();
    assert_eq!(
        calls.len(),
        2,
        "expected initial rev2..rev3 interdiff + single debounced rev1 diff, got: {calls:?}"
    );
    assert!(calls[1].contains("-r rev1"));
    let screen = render_text(&app, 120, 28);
    assert!(screen.contains("Diff Preview: rev1"));
    assert!(screen.contains("new_rev1"));

    app.shutdown();
    let _ = fs::remove_dir_all(&base);
}
