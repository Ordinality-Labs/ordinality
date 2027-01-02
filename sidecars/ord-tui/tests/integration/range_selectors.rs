//! End-to-end integration tests for `Tab::Log` and `Tab::Oplog` range selectors
//! and `ConfirmAction::OpRestore` diff drill-down against the real `ord` CLI.

use std::fs;
use std::time::Duration;

use crossterm::event::KeyCode;

use crate::common::input::{send_key, type_text};
use crate::common::process::{run_ord, setup_repo_with_initial_commit};
use crate::common::render::render_safe_at;
use crate::common::ENV_LOCK;
use ord_tui::app::{App, Tab};
use ord_tui::app_commands::LogTargetOp;
use ord_tui::client::OrdClient;
use ord_tui::modal::ActiveModal;
use ord_tui::model_diff::DiffTarget;

fn assert_no_error_banner(app: &App) {
    if let Some(ref banner) = app.banner {
        assert!(!banner.is_error, "unexpected error banner: {:?}", banner);
    }
}

#[test]
fn log_and_oplog_range_selectors_and_op_restore_diff_preview_end_to_end() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, _base, repo, key_dir) =
        setup_repo_with_initial_commit("range-selectors-e2e", "notes.txt", "v1\n", "commit one");
    // SAFETY: serialized by ENV_LOCK.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    fs::write(repo.join("notes.txt"), "v1\nv2\n").unwrap();
    let _ = run_ord(
        &ord,
        &repo,
        &key_dir,
        &["save", "-m", "commit two", "--non-interactive", "--json"],
    );
    fs::write(repo.join("notes.txt"), "v1\nv2\nv3\n").unwrap();
    let _ = run_ord(
        &ord,
        &repo,
        &key_dir,
        &["save", "-m", "commit three", "--non-interactive", "--json"],
    );

    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    // 1. Tab::Log visual compare ('m') -> RevisionRange diff -> Esc returns to Tab::Log
    app.select_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let one_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("commit one"))
        .expect("find commit one");
    let three_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("commit three"))
        .expect("find commit three");
    let rev_one = app.log.revisions[one_idx].revision.clone();
    let rev_three = app.log.revisions[three_idx].revision.clone();

    app.log_selected = one_idx;
    send_key(&mut app, KeyCode::Char('m'));
    assert!(app
        .log_target_select
        .as_ref()
        .is_some_and(|s| s.op == LogTargetOp::Compare));
    while app
        .log_target_select
        .as_ref()
        .is_some_and(|s| s.target_index != three_idx)
    {
        if app.log_target_select.as_ref().unwrap().target_index < three_idx {
            send_key(&mut app, KeyCode::Char('j'));
        } else {
            send_key(&mut app, KeyCode::Char('k'));
        }
    }
    let log_sel_screen = render_safe_at(&app, 140, 32);
    assert!(
        log_sel_screen.contains("[SRC]") && log_sel_screen.contains("[DST->]"),
        "expected [SRC] and [DST->] badges:\n{log_sel_screen}"
    );
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_no_error_banner(&app);
    assert_eq!(
        app.diff_target,
        DiffTarget::RevisionRange {
            from: rev_one.clone(),
            to: rev_three.clone(),
        }
    );
    assert!(app.diff_target_label.starts_with("range "));
    assert!(
        app.diff.files.iter().any(|f| f.path == "notes.txt"),
        "expected notes.txt in range diff: {:?}",
        app.diff.files
    );
    send_key(&mut app, KeyCode::Esc);
    assert_eq!(app.active_tab, Tab::Log);
    assert_eq!(app.log_selected, one_idx);

    // 2. Tab::Log manual revset fallback ('m' -> 'm')
    send_key(&mut app, KeyCode::Char('m'));
    send_key(&mut app, KeyCode::Char('m'));
    assert!(matches!(app.modal, Some(ActiveModal::TextPrompt(_))));
    type_text(&mut app, &rev_three);
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_no_error_banner(&app);
    assert!(app.diff.files.iter().any(|f| f.path == "notes.txt"));
    send_key(&mut app, KeyCode::Esc);
    assert_eq!(app.active_tab, Tab::Log);

    // 3. Tab::Oplog direct 'D' (from..@) and visual 'm' (from..to)
    app.select_tab(Tab::Oplog);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        app.oplog.operations.len() >= 2,
        "expected at least 2 oplog entries, got {}",
        app.oplog.operations.len()
    );
    let older_idx = app.oplog.operations.len() - 1;
    let newer_idx = 0;
    let older_op = app.oplog.operations[older_idx].op_id.clone();
    let newer_op = app.oplog.operations[newer_idx].op_id.clone();

    app.oplog_selected = older_idx;
    send_key(&mut app, KeyCode::Char('D'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_no_error_banner(&app);
    assert_eq!(
        app.diff_target,
        DiffTarget::OpDiff {
            from: older_op.clone(),
            to: None,
        }
    );
    assert!(app.diff_target_label.ends_with("..@"));
    send_key(&mut app, KeyCode::Esc);
    assert_eq!(app.active_tab, Tab::Oplog);
    assert_eq!(app.oplog_selected, older_idx);

    // Visual two-op compare via 'm' -> 'g' (index 0) -> Enter
    send_key(&mut app, KeyCode::Char('m'));
    send_key(&mut app, KeyCode::Char('g'));
    let oplog_sel_screen = render_safe_at(&app, 140, 32);
    assert!(
        oplog_sel_screen.contains("[SRC]") && oplog_sel_screen.contains("[DST->]"),
        "expected [SRC] and [DST->] in Oplog:\n{oplog_sel_screen}"
    );
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_no_error_banner(&app);
    assert_eq!(
        app.diff_target,
        DiffTarget::OpDiff {
            from: older_op.clone(),
            to: Some(newer_op),
        }
    );
    send_key(&mut app, KeyCode::Esc);
    assert_eq!(app.active_tab, Tab::Oplog);
    assert_eq!(app.oplog_selected, older_idx);

    // 4. OpRestore dry-run preview modal ('R') -> press 'd' to inspect diff without restoring
    send_key(&mut app, KeyCode::Char('R'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let restore_modal_screen = render_safe_at(&app, 140, 32);
    assert!(
        restore_modal_screen.contains("[d] to inspect diff"),
        "expected [d] to inspect diff hint in restore modal:\n{restore_modal_screen}"
    );
    send_key(&mut app, KeyCode::Char('d'));
    assert!(app.modal.is_none());
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_no_error_banner(&app);
    assert_eq!(
        app.diff_target,
        DiffTarget::OpDiff {
            from: older_op,
            to: None,
        }
    );
    send_key(&mut app, KeyCode::Esc);
    assert_eq!(app.active_tab, Tab::Oplog);
    assert_eq!(app.oplog_selected, older_idx);

    app.shutdown();
}
