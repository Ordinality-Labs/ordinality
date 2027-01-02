//! Unit tests for debounced inline diffstat and changed-file list in `Tab::Log` Revision Details.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use ratatui::backend::TestBackend;
use ratatui::Terminal;

use crate::app::{App, PaneFocus, Tab, TabLoadState, SELECTION_DEBOUNCE};
use crate::app_log_preview::{LogStatPreview, LOG_STAT_CACHE_CAPACITY};
use crate::client::{ClientError, OrdClient};
use crate::model::{DiffFile, DiffSummary, EnvelopeError, LogData, LogRevision, ShowStatData};
use crate::sanitize::is_unsafe_display_char;
use crate::ui::{draw, right_pane_lines_for_tab};
use crate::ui_detail_lines::build_log_detail_lines;
use crate::worker::{CancelSlot, RequestKind, WorkerPayload, WorkerResponse};

fn offline_app() -> App {
    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    App::new_offline(client, None)
}

fn sample_rev(id: &str, working_copy: bool) -> LogRevision {
    LogRevision {
        change_id: format!("chg_{id}1234"),
        revision: format!("rev_{id}5678"),
        parents: Vec::new(),
        effective_parents: Vec::new(),
        time: 0,
        timestamp: "2027-01-02T00:00:00Z".to_owned(),
        signer: "alice".to_owned(),
        agent_run: None,
        tag: None,
        description: format!("commit {id}"),
        working_copy,
        has_conflict: false,
        branches: Vec::new(),
        remotes: Vec::new(),
        tags: Vec::new(),
    }
}

fn sample_log(revs: Vec<LogRevision>) -> LogData {
    LogData {
        schema: String::new(),
        mode: String::new(),
        revisions: revs,
    }
}

fn sample_stat(rev_id: &str, files: Vec<DiffFile>) -> ShowStatData {
    let mut insertions = 0u64;
    let mut deletions = 0u64;
    for f in &files {
        insertions += f.insertions.unwrap_or(0);
        deletions += f.deletions.unwrap_or(0);
    }
    ShowStatData {
        change_id: format!("chg_{rev_id}"),
        revision: rev_id.to_owned(),
        from: None,
        to: rev_id.to_owned(),
        summary: DiffSummary {
            files: u64::try_from(files.len()).unwrap_or(u64::MAX),
            insertions,
            deletions,
        },
        files,
    }
}

fn sample_file(path: &str, change: &str, ins: u64, del: u64) -> DiffFile {
    DiffFile {
        path: path.to_owned(),
        change: change.to_owned(),
        binary: false,
        insertions: Some(ins),
        deletions: Some(del),
        old_path: None,
        patch: None,
    }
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

#[test]
fn debounce_scheduled_on_log_load_selection_change_and_filter_change() {
    let mut app = offline_app();
    app.active_tab = Tab::Log;
    app.selection_debounce = SELECTION_DEBOUNCE;

    // 1. Log load completion schedules a 120ms debounced preview for the first revision.
    app.latest_tab_req[Tab::Log.index()] = Some(10);
    app.apply_worker_response(WorkerResponse {
        id: 10,
        payload: WorkerPayload::Log(Ok(sample_log(vec![
            sample_rev("alpha", false),
            sample_rev("beta", false),
        ]))),
    });
    assert_eq!(app.tab_states[Tab::Log.index()], TabLoadState::Loaded);
    let (pending_rev, due) = app
        .pending_log_stat_debounce
        .as_ref()
        .expect("log load must schedule debounced preview");
    assert_eq!(pending_rev, "rev_alpha5678");
    assert!(due.saturating_duration_since(Instant::now()) <= SELECTION_DEBOUNCE);
    assert!(app.is_loading());
    assert!(app.is_log_stat_loading());

    // 2. Moving selection down schedules a debounced preview for rev_beta5678.
    app.select_list_index(1);
    assert_eq!(app.log_selected, 1);
    assert_eq!(
        app.pending_log_stat_debounce
            .as_ref()
            .map(|(r, _)| r.as_str()),
        Some("rev_beta5678")
    );

    // 3. Flushing debounced preview dispatches RequestKind::LogShow.
    assert!(app.flush_debounced());
    assert!(app.pending_log_stat_debounce.is_none());
    let req_id = app
        .latest_log_stat_req
        .expect("flushing debounce must allocate a request id");

    // 4. Applying matching preview response loads the diffstat.
    app.apply_worker_response(WorkerResponse {
        id: req_id,
        payload: WorkerPayload::LogShow {
            revision: "rev_beta5678".to_owned(),
            result: Ok(sample_stat(
                "rev_beta5678",
                vec![sample_file("src/beta.rs", "modified", 5, 2)],
            )),
        },
    });
    assert!(matches!(
        &app.log_stat_preview,
        LogStatPreview::Loaded { revision, .. } if revision == "rev_beta5678"
    ));

    // 5. Filter that keeps the same selected revision does NOT clear or re-fetch.
    app.tab_filters[Tab::Log.index()] = "beta".to_owned();
    app.on_filter_changed();
    assert!(app.pending_log_stat_debounce.is_none());
    assert!(matches!(
        &app.log_stat_preview,
        LogStatPreview::Loaded { revision, .. } if revision == "rev_beta5678"
    ));

    // 6. Filter that changes selected revision to "alpha" schedules a new debounced fetch.
    app.tab_filters[Tab::Log.index()] = "alpha".to_owned();
    app.on_filter_changed();
    assert_eq!(
        app.pending_log_stat_debounce
            .as_ref()
            .map(|(r, _)| r.as_str()),
        Some("rev_alpha5678")
    );

    // 7. Filter that matches nothing clears pending debounce and sets preview to Idle.
    app.tab_filters[Tab::Log.index()] = "nonexistent".to_owned();
    app.on_filter_changed();
    assert!(app.pending_log_stat_debounce.is_none());
    assert!(matches!(app.log_stat_preview, LogStatPreview::Idle));
}

#[test]
fn immutable_revisions_use_cache_while_working_copy_always_refreshes() {
    let mut app = offline_app();
    app.active_tab = Tab::Log;
    app.log = sample_log(vec![sample_rev("wc", true), sample_rev("imm", false)]);
    app.tab_states[Tab::Log.index()] = TabLoadState::Loaded;

    // Load immutable revision (index 1).
    app.select_list_index(1);
    app.flush_debounced();
    let imm_id = app.latest_log_stat_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id: imm_id,
        payload: WorkerPayload::LogShow {
            revision: "rev_imm5678".to_owned(),
            result: Ok(sample_stat(
                "rev_imm5678",
                vec![sample_file("src/imm.rs", "added", 10, 0)],
            )),
        },
    });
    assert_eq!(app.log_stat_cache.len(), 1);

    // Move to working copy (index 0) and load it.
    app.select_list_index(0);
    assert!(app.pending_log_stat_debounce.is_some());
    app.flush_debounced();
    let wc_id = app.latest_log_stat_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id: wc_id,
        payload: WorkerPayload::LogShow {
            revision: "rev_wc5678".to_owned(),
            result: Ok(sample_stat(
                "rev_wc5678",
                vec![sample_file("src/wc.rs", "modified", 1, 1)],
            )),
        },
    });
    // Working copy must NOT be cached.
    assert_eq!(app.log_stat_cache.len(), 1);

    // Revisiting immutable revision (index 1) serves immediately from cache without debounce.
    app.select_list_index(1);
    assert!(app.pending_log_stat_debounce.is_none());
    assert!(app.latest_log_stat_req.is_none());
    assert!(matches!(
        &app.log_stat_preview,
        LogStatPreview::Loaded { revision, .. } if revision == "rev_imm5678"
    ));

    // Revisiting working copy (index 0) ALWAYS schedules a fresh debounced fetch.
    app.select_list_index(0);
    assert_eq!(
        app.pending_log_stat_debounce
            .as_ref()
            .map(|(r, _)| r.as_str()),
        Some("rev_wc5678")
    );
}

#[test]
fn cache_is_bounded_to_64_entries_and_cleared_on_refresh_and_invalidation() {
    let mut app = offline_app();
    app.active_tab = Tab::Log;

    for idx in 0..(LOG_STAT_CACHE_CAPACITY + 10) {
        let rev_id = format!("rev_{idx:03}");
        app.log_stat_cache
            .insert(rev_id.clone(), sample_stat(&rev_id, Vec::new()));
    }
    assert_eq!(app.log_stat_cache.len(), LOG_STAT_CACHE_CAPACITY);
    assert!(app.log_stat_cache.get("rev_000").is_none());
    assert!(app
        .log_stat_cache
        .get(&format!("rev_{:03}", LOG_STAT_CACHE_CAPACITY + 9))
        .is_some());

    // refresh_tab(Tab::Log) clears cache and cancels pending debounce.
    app.pending_log_stat_debounce = Some(("rev_070".to_owned(), Instant::now()));
    app.refresh_tab(Tab::Log);
    assert_eq!(app.log_stat_cache.len(), 0);
    assert!(app.pending_log_stat_debounce.is_none());
    assert!(matches!(app.log_stat_preview, LogStatPreview::Idle));

    // mark_all_tabs_dirty also clears cache and pending state.
    app.log_stat_cache
        .insert("rev_keep".to_owned(), sample_stat("rev_keep", Vec::new()));
    app.pending_log_stat_debounce = Some(("rev_keep".to_owned(), Instant::now()));
    app.mark_all_tabs_dirty();
    assert_eq!(app.log_stat_cache.len(), 0);
    assert!(app.pending_log_stat_debounce.is_none());
    assert!(matches!(app.log_stat_preview, LogStatPreview::Idle));
}

#[test]
fn stale_and_mismatched_log_stat_responses_are_rejected() {
    let mut app = offline_app();
    app.active_tab = Tab::Log;
    app.log = sample_log(vec![sample_rev("a", false), sample_rev("b", false)]);

    app.request_log_stat("rev_a5678".to_owned());
    let stale_id = app.latest_log_stat_req.unwrap();
    app.select_list_index(1);
    app.flush_debounced();
    let fresh_id = app.latest_log_stat_req.unwrap();
    assert!(fresh_id > stale_id);

    // Stale request ID is discarded.
    app.apply_worker_response(WorkerResponse {
        id: stale_id,
        payload: WorkerPayload::LogShow {
            revision: "rev_a5678".to_owned(),
            result: Ok(sample_stat(
                "rev_a5678",
                vec![sample_file("src/stale.rs", "modified", 1, 0)],
            )),
        },
    });
    assert!(!matches!(
        app.log_stat_preview,
        LogStatPreview::Loaded { .. }
    ));

    // Fresh request ID with wrong revision is also discarded.
    app.apply_worker_response(WorkerResponse {
        id: fresh_id,
        payload: WorkerPayload::LogShow {
            revision: "rev_a5678".to_owned(),
            result: Ok(sample_stat(
                "rev_a5678",
                vec![sample_file("src/wrong.rs", "modified", 1, 0)],
            )),
        },
    });
    assert!(!matches!(
        app.log_stat_preview,
        LogStatPreview::Loaded { .. }
    ));

    // Fresh request ID with matching revision is applied.
    app.apply_worker_response(WorkerResponse {
        id: fresh_id,
        payload: WorkerPayload::LogShow {
            revision: "rev_b5678".to_owned(),
            result: Ok(sample_stat(
                "rev_b5678",
                vec![sample_file("src/fresh.rs", "added", 4, 0)],
            )),
        },
    });
    assert!(matches!(
        &app.log_stat_preview,
        LogStatPreview::Loaded { revision, .. } if revision == "rev_b5678"
    ));
}

#[test]
fn cancellation_slot_is_isolated_and_cleared_on_tab_switch_drilldown_and_shutdown() {
    assert_eq!(
        RequestKind::LogShow {
            revision: "rev_1".to_owned()
        }
        .cancel_slot(),
        CancelSlot::LogShow
    );
    assert_ne!(CancelSlot::LogShow, CancelSlot::Log);
    assert_ne!(CancelSlot::LogShow, CancelSlot::Diff);

    let mut app = offline_app();
    app.active_tab = Tab::Log;
    app.tab_states[Tab::Log.index()] = TabLoadState::Loaded;
    app.log = sample_log(vec![sample_rev("one", false), sample_rev("two", false)]);

    // Switching away from Tab::Log cancels pending debounce and resets Loading -> Idle.
    app.select_list_index(1);
    assert!(app.pending_log_stat_debounce.is_some());
    app.select_tab(Tab::Status);
    assert!(app.pending_log_stat_debounce.is_none());
    assert!(app.latest_log_stat_req.is_none());
    assert!(matches!(app.log_stat_preview, LogStatPreview::Idle));

    // Switching back to loaded Tab::Log reschedules the preview.
    app.select_tab(Tab::Log);
    assert_eq!(
        app.pending_log_stat_debounce
            .as_ref()
            .map(|(r, _)| r.as_str()),
        Some("rev_two5678")
    );

    // Drilling down to Tab::Diff via Enter cancels pending LogShow request.
    app.open_diff_for_selected_log();
    assert_eq!(app.active_tab, Tab::Diff);
    assert!(app.pending_log_stat_debounce.is_none());
    assert!(app.latest_log_stat_req.is_none());

    // Returning from Tab::Diff reschedules if not yet loaded.
    assert!(app.return_from_diff());
    assert_eq!(app.active_tab, Tab::Log);
    assert!(app.pending_log_stat_debounce.is_some());

    // shutdown clears pending debounce and request ID.
    app.flush_due_debounces(Instant::now() + Duration::from_secs(1));
    app.shutdown();
    assert!(app.pending_log_stat_debounce.is_none());
    assert!(app.latest_log_stat_req.is_none());
}

#[test]
fn renders_sanitized_changed_files_summary_empty_and_error_states() {
    let mut app = offline_app();
    app.active_tab = Tab::Log;
    app.log = sample_log(vec![sample_rev("render", false)]);

    // Loaded with rename, binary, and unsafe control/bidi characters.
    let files = vec![
        DiffFile {
            path: "src/evil\x1b[31m\u{202e}file.rs".to_owned(),
            change: "renamed".to_owned(),
            binary: false,
            insertions: Some(7),
            deletions: Some(3),
            old_path: Some("src/old\x07path.rs".to_owned()),
            patch: None,
        },
        DiffFile {
            path: "assets/img.png".to_owned(),
            change: "added".to_owned(),
            binary: true,
            insertions: None,
            deletions: None,
            old_path: None,
            patch: None,
        },
    ];
    app.log_stat_preview = LogStatPreview::Loaded {
        revision: "rev_render5678".to_owned(),
        data: sample_stat("rev_render5678", files),
    };

    let lines = build_log_detail_lines(&app, &app.theme);
    let joined: String = lines
        .iter()
        .map(|l| {
            l.spans
                .iter()
                .map(|s| s.content.as_ref())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        joined.contains("Changed Files (2 files, +7/-3):"),
        "lines:\n{joined}"
    );
    assert!(joined.contains("[R] "), "lines:\n{joined}");
    assert!(
        joined.contains("\\x1b"),
        "escape must be sanitized:\n{joined}"
    );
    assert!(
        joined.contains("from src/old\\x07path.rs"),
        "rename origin:\n{joined}"
    );
    assert!(
        joined.contains("[A] assets/img.png (binary)"),
        "binary:\n{joined}"
    );
    for line in &lines {
        for span in &line.spans {
            assert!(
                !span.content.chars().any(is_unsafe_display_char),
                "unsafe char leaked in span: {:?}",
                span.content
            );
        }
    }

    // Empty diff displays `(no file changes)`.
    app.log_stat_preview = LogStatPreview::Loaded {
        revision: "rev_render5678".to_owned(),
        data: sample_stat("rev_render5678", Vec::new()),
    };
    let rendered_empty = render_text(&app, 120, 20);
    assert!(
        rendered_empty.contains("(no file changes)"),
        "rendered:\n{rendered_empty}"
    );

    // Loading state renders compact single-line header.
    app.log_stat_preview = LogStatPreview::Loading {
        revision: "rev_render5678".to_owned(),
    };
    let loading_rendered = render_text(&app, 120, 20);
    assert!(
        loading_rendered.contains("Changed Files: Loading..."),
        "loading:\n{loading_rendered}"
    );

    // Error state sanitizes message.
    app.request_log_stat("rev_render5678".to_owned());
    let err_id = app.latest_log_stat_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id: err_id,
        payload: WorkerPayload::LogShow {
            revision: "rev_render5678".to_owned(),
            result: Err(ClientError::Envelope {
                command: "show".to_owned(),
                error: EnvelopeError {
                    kind: "rev_not_found".to_owned(),
                    message: "bad\x1b[31mrev".to_owned(),
                    hint: None,
                },
            }),
        },
    });
    let err_lines = build_log_detail_lines(&app, &app.theme);
    let err_text: String = err_lines
        .iter()
        .map(|l| {
            l.spans
                .iter()
                .map(|s| s.content.as_ref())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(err_text.contains("Error: "), "err:\n{err_text}");
    assert!(
        err_text.contains("\\x1b"),
        "err must be sanitized:\n{err_text}"
    );
}

#[test]
fn detail_content_lines_scrolling_and_pane_search_match_rendered_stat_lines() {
    let mut app = offline_app();
    app.active_tab = Tab::Log;
    app.focused_pane = PaneFocus::Right;
    app.viewport_height.set(10);
    app.log = sample_log(vec![sample_rev("many", false)]);

    let files: Vec<DiffFile> = (0..25)
        .map(|i| sample_file(&format!("src/module_{i:02}.rs"), "modified", i as u64, 1))
        .collect();
    app.request_log_stat("rev_many5678".to_owned());
    let req_id = app.latest_log_stat_req.unwrap();
    app.apply_worker_response(WorkerResponse {
        id: req_id,
        payload: WorkerPayload::LogShow {
            revision: "rev_many5678".to_owned(),
            result: Ok(sample_stat("rev_many5678", files)),
        },
    });

    let rendered_count = build_log_detail_lines(&app, &app.theme).len();
    assert_eq!(app.detail_content_lines(PaneFocus::Right), rendered_count);
    assert!(rendered_count >= 30);

    // Jumping to bottom reaches the end of the file list without clipping.
    app.jump_bottom();
    let expected_max = u16::try_from(rendered_count.saturating_sub(10)).unwrap();
    assert_eq!(app.log_scroll, expected_max);

    // Pane search finds changed file paths in right_pane_lines_for_tab(Tab::Log).
    let pane_lines = right_pane_lines_for_tab(&app, Tab::Log);
    assert!(pane_lines.iter().any(|l| {
        l.spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect::<String>()
            .contains("src/module_24.rs")
    }));
}
