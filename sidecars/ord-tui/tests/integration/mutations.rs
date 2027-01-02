//! End-to-end state-machine and CLI integration tests for daily VCS mutations in `ord-tui`.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::KeyCode;

use crate::common::client::branch_list;
use crate::common::input::{send_key, type_text};
use crate::common::process::{run_ord, setup_repo_with_initial_commit};
use crate::common::render::render_safe_at;
use crate::common::ENV_LOCK;
use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::modal::{
    ActiveModal, PickerAction, PickerItem, PickerModal, PromptAction, TextPromptModal,
};

#[test]
fn save_describe_restore_undo_redo_and_revset_filter_workflow() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) =
        setup_repo_with_initial_commit("mut-basic", "file.txt", "base line\n", "initial commit");
    // SAFETY: serialized by ENV_LOCK across tests in this integration binary.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }
    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    // Modify file.txt and refresh
    fs::write(repo.join("file.txt"), "base line\nchanged line\n").expect("modify file");
    app.invalidate_and_refresh_active();
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.status.changes.len(), 1);

    // 1. Restore dry-run preview + Esc cancel leaves file modified
    app.active_tab = Tab::Status;
    send_key(&mut app, KeyCode::Char('x'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let restore_modal = render_safe_at(&app, 140, 36);
    assert!(restore_modal.contains("Dry-Run Preview: ord restore"));
    send_key(&mut app, KeyCode::Esc);
    assert!(app.modal.is_none());
    assert_eq!(
        fs::read_to_string(repo.join("file.txt")).unwrap(),
        "base line\nchanged line\n"
    );

    // 2. Restore dry-run preview + 'y' confirmation reverts file and refreshes status
    send_key(&mut app, KeyCode::Char('x'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert_eq!(
        fs::read_to_string(repo.join("file.txt")).unwrap(),
        "base line\n"
    );
    assert!(app.status.changes.is_empty());

    // 3. Save prompt: test Backspace, Esc cancellation (zero mutations), then real Save
    fs::write(repo.join("file.txt"), "base line\nsaved v2\n").expect("write v2");
    app.invalidate_and_refresh_active();
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    send_key(&mut app, KeyCode::Char('s'));
    assert!(matches!(app.modal, Some(ActiveModal::TextPrompt(_))));
    type_text(&mut app, "discard-me");
    send_key(&mut app, KeyCode::Esc);
    assert!(app.modal.is_none());
    assert!(!app.status.changes.is_empty(), "Esc must not mutate repo");

    send_key(&mut app, KeyCode::Char('s'));
    type_text(&mut app, "second commitX");
    send_key(&mut app, KeyCode::Backspace);
    let prompt_screen = render_safe_at(&app, 140, 36);
    assert!(prompt_screen.contains("second commit"));
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert!(app.status.changes.is_empty());
    app.select_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        app.log
            .revisions
            .iter()
            .any(|r| r.description.contains("second commit")),
        "invalidate_and_refresh_active should mark Log dirty so visiting it loads newly saved commit"
    );

    // 4. Describe on Log tab (pre-populated with existing description, empty rejected)
    let idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("second commit"))
        .expect("find second commit");
    app.log_selected = idx;
    send_key(&mut app, KeyCode::Char('d'));
    let prefilled_len = match app.modal {
        Some(ActiveModal::TextPrompt(ref prompt)) => {
            assert_eq!(prompt.input, "second commit");
            prompt.input.len()
        }
        _ => panic!("expected TextPrompt modal for describe"),
    };
    for _ in 0..prefilled_len {
        send_key(&mut app, KeyCode::Backspace);
    }
    type_text(&mut app, "renamed second commit");
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert!(app
        .log
        .revisions
        .iter()
        .any(|r| r.description == "renamed second commit"));

    // 5. Log revset filter ('/') picker, custom revset, invalid revset, and Esc reset
    send_key(&mut app, KeyCode::Char('/'));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if p.action == ord_tui::modal::PickerAction::SelectLogRevset
    ));
    // Jump to "Custom revset expression..." at bottom of picker and open TextPromptModal
    send_key(&mut app, KeyCode::Char('G'));
    send_key(&mut app, KeyCode::Enter);
    type_text(&mut app, "@-..@");
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.log_revset.as_deref(), Some("@-..@"));
    assert_eq!(
        app.log_revset_history.front().map(String::as_str),
        Some("@-..@")
    );
    assert_eq!(app.log.revisions.len(), 1);
    let filtered_screen = render_safe_at(&app, 140, 36);
    assert!(filtered_screen.contains("[revset: @-..@]"));
    assert!(filtered_screen.contains("Esc: Reset"));

    // Invalid revset surfaces structured error banner without losing prior filter or polluting history
    send_key(&mut app, KeyCode::Char('/'));
    send_key(&mut app, KeyCode::Char('G'));
    send_key(&mut app, KeyCode::Enter);
    type_text(&mut app, "((invalid");
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let banner = app.banner.as_ref().expect("error banner expected");
    assert!(banner.is_error);
    assert_eq!(app.log_revset.as_deref(), Some("@-..@"));
    assert!(!app.log_revset_history.iter().any(|e| e.contains("invalid")));

    // Clear revset filter with a single Esc keypress
    send_key(&mut app, KeyCode::Esc);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.log_revset.is_none());
    assert!(app.log.revisions.len() >= 2);

    // Selecting a built-in preset from `/` picker applies immediately and records history
    send_key(&mut app, KeyCode::Char('/'));
    // First preset is `mine()` when no revset is active
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.log_revset.as_deref(), Some("mine()"));
    assert_eq!(
        app.log_revset_history.front().map(String::as_str),
        Some("mine()")
    );

    // Quick jumps on Tab::Log: `@` jumps to working copy, `b` jumps to branch ref
    send_key(&mut app, KeyCode::Esc);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.log_revset.is_none());
    send_key(&mut app, KeyCode::Char('G'));
    send_key(&mut app, KeyCode::Char('@'));
    assert!(app.selected_log_revision().is_some_and(|r| r.working_copy));
    send_key(&mut app, KeyCode::Char('b'));
    if matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if p.action == ord_tui::modal::PickerAction::LogJumpRef
    ) {
        send_key(&mut app, KeyCode::Enter);
        assert!(app.modal.is_none());
    }

    // 6. Global undo ('u' outside Tab::Agents) and redo ('U') with dry-run confirmation
    app.select_tab(Tab::Status);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    send_key(&mut app, KeyCode::Char('u'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let undo_screen = render_safe_at(&app, 140, 36);
    assert!(undo_screen.contains("Dry-Run Preview: ord undo"));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    app.select_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        app.log
            .revisions
            .iter()
            .any(|r| r.description.contains("second commit")),
        "undo should revert describe"
    );

    app.select_tab(Tab::Status);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    send_key(&mut app, KeyCode::Char('U'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let redo_screen = render_safe_at(&app, 140, 36);
    assert!(redo_screen.contains("Dry-Run Preview: ord redo"));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    app.select_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        app.log
            .revisions
            .iter()
            .any(|r| r.description.contains("renamed second commit")),
        "redo should re-apply describe"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn branch_create_switch_delete_squash_and_rebase_workflow() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) =
        setup_repo_with_initial_commit("mut-branch", "file.txt", "base line\n", "initial commit");
    // SAFETY: serialized by ENV_LOCK across tests in this integration binary.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }
    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    // 1. Create branch 'feature' via 'n'
    app.select_tab(Tab::Status);
    send_key(&mut app, KeyCode::Char('n'));
    type_text(&mut app, "feature");
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    let branches = branch_list(&app.client).expect("branch list");
    assert!(branches.branches.iter().any(|b| b.name == "feature"));

    // 2. Switch to 'feature' via 'c' picker -> dry-run confirm -> 'y'
    send_key(&mut app, KeyCode::Char('c'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    let picker_screen = render_safe_at(&app, 140, 36);
    assert!(picker_screen.contains("Switch Branch"));
    // Move selection to 'feature'
    if let Some(ActiveModal::Picker(ref picker)) = app.modal
        && let Some(target_idx) = picker.items.iter().position(|i| i.value == "feature")
    {
        while let Some(ActiveModal::Picker(ref p)) = app.modal
            && p.selected != target_idx
        {
            if p.selected < target_idx {
                send_key(&mut app, KeyCode::Down);
            } else {
                send_key(&mut app, KeyCode::Up);
            }
        }
    }
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let sw_screen = render_safe_at(&app, 140, 36);
    assert!(sw_screen.contains("Dry-Run Preview: ord switch"));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    let branches = branch_list(&app.client).expect("branch list after switch");
    assert_eq!(branches.head.branch.as_deref(), Some("feature"));

    // 3. Make two commits on feature, squash second into first via 'S' on Log tab
    fs::write(repo.join("feat.txt"), "part 1\n").expect("write feat 1");
    app.client.save("feat part 1", false).expect("save part 1");
    fs::write(repo.join("feat.txt"), "part 1\npart 2\n").expect("write feat 2");
    app.client.save("feat part 2", false).expect("save part 2");
    app.invalidate_and_refresh_active();
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    app.select_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let part2_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("feat part 2"))
        .expect("find feat part 2");
    let part1_rev = app
        .log
        .revisions
        .iter()
        .find(|r| r.description.contains("feat part 1"))
        .expect("find feat part 1")
        .revision
        .clone();
    app.log_selected = part2_idx;
    send_key(&mut app, KeyCode::Char('S'));
    assert!(app.log_target_select.is_some());
    send_key(&mut app, KeyCode::Char('m'));
    assert!(matches!(app.modal, Some(ActiveModal::TextPrompt(_))));
    type_text(&mut app, &part1_rev);
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let squash_screen = render_safe_at(&app, 140, 36);
    assert!(squash_screen.contains("Dry-Run Preview: ord squash"));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert!(
        !app.banner.as_ref().is_some_and(|b| b.is_error),
        "squash should succeed, banner: {:?}",
        app.banner
    );

    // 4. Rebase via 'R' on Log tab (re-parenting onto initial commit)
    let init_rev = app
        .log
        .revisions
        .iter()
        .find(|r| r.description.contains("initial commit"))
        .expect("find initial commit")
        .revision
        .clone();
    let feat_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("feat part 1"))
        .expect("find squashed feat commit");
    app.log_selected = feat_idx;
    send_key(&mut app, KeyCode::Char('R'));
    assert!(app.log_target_select.is_some());
    send_key(&mut app, KeyCode::Char('m'));
    type_text(&mut app, &init_rev);
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let rebase_screen = render_safe_at(&app, 140, 36);
    assert!(rebase_screen.contains("Dry-Run Preview: ord rebase"));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert!(
        !app.banner.as_ref().is_some_and(|b| b.is_error),
        "rebase should succeed, banner: {:?}",
        app.banner
    );

    // 5. Attempting to delete the currently active branch 'feature' surfaces a structured error banner
    send_key(&mut app, KeyCode::Char('D'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    if let Some(ActiveModal::Picker(ref picker)) = app.modal
        && let Some(target_idx) = picker.items.iter().position(|i| i.value == "feature")
    {
        while let Some(ActiveModal::Picker(ref p)) = app.modal
            && p.selected != target_idx
        {
            if p.selected < target_idx {
                send_key(&mut app, KeyCode::Down);
            } else {
                send_key(&mut app, KeyCode::Up);
            }
        }
    }
    send_key(&mut app, KeyCode::Enter);
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert!(
        app.banner.as_ref().is_some_and(|b| b.is_error),
        "deleting active branch should surface structured error banner"
    );

    // 6. Switch back to 'main' with uncommitted edits -> opens Carry/Discard strategy picker -> dry-run -> confirm
    fs::write(repo.join("dirty.txt"), "uncommitted\n").expect("write dirty.txt");
    app.select_tab(Tab::Status);
    app.invalidate_and_refresh_active();
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(!app.status.changes.is_empty());
    send_key(&mut app, KeyCode::Char('c'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    if let Some(ActiveModal::Picker(ref picker)) = app.modal
        && let Some(target_idx) = picker.items.iter().position(|i| i.value == "main")
    {
        while let Some(ActiveModal::Picker(ref p)) = app.modal
            && p.selected != target_idx
        {
            if p.selected < target_idx {
                send_key(&mut app, KeyCode::Down);
            } else {
                send_key(&mut app, KeyCode::Up);
            }
        }
    }
    send_key(&mut app, KeyCode::Enter);
    // Should open the dirty-strategy picker (Carry vs Discard)
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    let strat_screen = render_safe_at(&app, 140, 36);
    assert!(strat_screen.contains("Working Copy Has Changes"));
    // Choose Discard (second item)
    send_key(&mut app, KeyCode::Down);
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let discard_screen = render_safe_at(&app, 140, 36);
    assert!(discard_screen.contains("--discard"));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    let branches = branch_list(&app.client).expect("branch list after switch to main");
    assert_eq!(branches.head.branch.as_deref(), Some("main"));

    // 7. Now delete non-active branch 'feature' via 'D' picker -> confirm -> 'y'
    send_key(&mut app, KeyCode::Char('D'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    if let Some(ActiveModal::Picker(ref picker)) = app.modal
        && let Some(target_idx) = picker.items.iter().position(|i| i.value == "feature")
    {
        while let Some(ActiveModal::Picker(ref p)) = app.modal
            && p.selected != target_idx
        {
            if p.selected < target_idx {
                send_key(&mut app, KeyCode::Down);
            } else {
                send_key(&mut app, KeyCode::Up);
            }
        }
    }
    send_key(&mut app, KeyCode::Enter);
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    let branches = branch_list(&app.client).expect("branch list after delete");
    assert!(!branches.branches.iter().any(|b| b.name == "feature"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn conflict_resolution_take_and_mark_resolved_workflow() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) =
        setup_repo_with_initial_commit("mut-conflict", "file.txt", "base line\n", "initial commit");
    // SAFETY: serialized by ENV_LOCK across tests in this integration binary.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }
    let client = OrdClient::new(ord.clone(), repo.clone(), "5s".to_owned());

    // Create two diverging branches that modify the same line of file.txt, then rebase to create a conflict
    run_ord(&ord, &repo, &key_dir, &["branch", "create", "side-a"]);
    run_ord(&ord, &repo, &key_dir, &["branch", "create", "side-b"]);

    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["switch", "--non-interactive", "side-a"],
    );
    fs::write(repo.join("file.txt"), "side a version\n").expect("write side a");
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["save", "-m", "side a change", "--non-interactive"],
    );

    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["switch", "--non-interactive", "side-b"],
    );
    fs::write(repo.join("file.txt"), "side b version\n").expect("write side b");
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["save", "-m", "side b change", "--non-interactive"],
    );

    // Rebase side-b's commit onto side-a to create a real conflict in working copy
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["rebase", "-s", "@-", "-d", "side-a"],
    );

    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    app.select_tab(Tab::Conflicts);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(
        app.conflicts.conflicts.len(),
        1,
        "expected 1 active conflict after conflicting rebase"
    );

    // 1. Resolve via 't' (ConflictSide picker -> choose 'current' -> dry-run confirm -> Esc cancels, then 'y' applies)
    send_key(&mut app, KeyCode::Char('t'));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    let take_screen = render_safe_at(&app, 140, 36);
    assert!(take_screen.contains("Resolve Conflict (--take)"));
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let take_confirm_screen = render_safe_at(&app, 140, 36);
    assert!(take_confirm_screen.contains("Dry-Run Preview: ord resolve --take current"));
    // Cancel leaves conflict untouched
    send_key(&mut app, KeyCode::Esc);
    assert!(app.modal.is_none());
    assert_eq!(
        app.conflicts.conflicts.len(),
        1,
        "canceling --take confirmation must leave conflict untouched"
    );
    // Confirming with 'y' executes the resolution
    send_key(&mut app, KeyCode::Char('t'));
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert!(
        app.conflicts.conflicts.is_empty(),
        "conflict should be resolved after confirmed --take current, banner: {:?}",
        app.banner
    );

    // 2. Undo the resolution so the conflict returns, then edit file cleanly and resolve via 'm' (--mark-resolved)
    app.client.undo(false).expect("undo resolve");
    app.invalidate_and_refresh_active();
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.conflicts.conflicts.len(), 1);
    fs::write(repo.join("file.txt"), "manually merged version\n").expect("write manual merge");

    send_key(&mut app, KeyCode::Char('m'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let mark_screen = render_safe_at(&app, 140, 36);
    assert!(mark_screen.contains("Dry-Run Preview: ord resolve --mark-resolved"));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert!(
        app.conflicts.conflicts.is_empty(),
        "conflict should be resolved after --mark-resolved, banner: {:?}",
        app.banner
    );
    assert_eq!(
        fs::read_to_string(repo.join("file.txt")).unwrap(),
        "manually merged version\n"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn modals_sanitize_control_and_bidi_sequences() {
    let payload = "\x1b]0;ORD_TUI_MARKER\x07\x1b[31m\u{202e}";
    let client = OrdClient::new(
        PathBuf::from("ord-nonexistent"),
        PathBuf::from("/tmp/repo"),
        "5s".to_owned(),
    );
    let mut app = App::new(client, None);

    app.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
        format!(" Prompt {payload} "),
        format!("Enter {payload}"),
        format!("val_{payload}"),
        format!("hint_{payload}"),
        PromptAction::Save,
        false,
    )));
    let prompt_screen = render_safe_at(&app, 140, 36);
    assert!(prompt_screen.contains("\\x1b"));
    assert!(prompt_screen.contains("\\xe2\\x80\\xae"));

    app.modal = Some(ActiveModal::Picker(PickerModal::new(
        format!(" Picker {payload} "),
        format!("Sub {payload}"),
        vec![PickerItem {
            label: format!("lbl_{payload}"),
            detail: format!("det_{payload}"),
            value: "v".to_owned(),
        }],
        PickerAction::SwitchBranch,
    )));
    let picker_screen = render_safe_at(&app, 140, 36);
    assert!(picker_screen.contains("\\x1b"));
    assert!(picker_screen.contains("\\xe2\\x80\\xae"));

    // Help modal renders cleanly with new keybindings
    app.modal = None;
    app.show_help = true;
    let help_screen = render_safe_at(&app, 140, 36);
    assert!(help_screen.contains("ord save --non-interactive"));
    assert!(help_screen.contains("ord log -r"));
    assert!(help_screen.contains("ord op restore"));
}

#[test]
fn oplog_tab_filters_previews_and_restores_operation_with_dry_run_confirm_and_cancel() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) = setup_repo_with_initial_commit(
        "mut-oplog-restore",
        "file.txt",
        "base line\n",
        "initial commit",
    );
    // SAFETY: serialized by ENV_LOCK across tests in this integration binary.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }
    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    // Create a second commit so we can restore back to the first save operation.
    fs::write(repo.join("file.txt"), "base line\nsecond version\n").expect("write v2");
    app.client.save("second commit", false).expect("save v2");

    // Open Tab::Oplog via key '-'
    send_key(&mut app, KeyCode::Char('-'));
    assert_eq!(app.active_tab, Tab::Oplog);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        app.oplog.operations.len() >= 2,
        "expected at least 2 operations, got {}",
        app.oplog.operations.len()
    );
    assert!(app.oplog_detail.is_some());

    // Render Tab::Oplog and confirm details pane renders cleanly
    let oplog_screen = render_safe_at(&app, 140, 36);
    assert!(oplog_screen.contains("Operation Log"));
    assert!(oplog_screen.contains("Operation Details"));

    // Find the older 'save' operation (the initial commit before second commit)
    let older_save_idx = app
        .oplog
        .operations
        .iter()
        .enumerate()
        .filter(|(_, op)| op.op_type == "save")
        .nth(1)
        .map(|(idx, _)| idx)
        .expect("expected at least two save operations");
    for _ in 0..older_save_idx {
        send_key(&mut app, KeyCode::Char('j'));
    }
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    // 1. Trigger dry-run restore via 'R', verify modal content, and cancel with Esc (no mutation).
    send_key(&mut app, KeyCode::Char('R'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let dry_run_screen = render_safe_at(&app, 140, 36);
    assert!(dry_run_screen.contains("Confirm Operation Restore"));
    assert!(dry_run_screen.contains("Dry-Run Preview: ord op restore"));
    assert!(dry_run_screen.contains("file.txt"));
    send_key(&mut app, KeyCode::Esc);
    assert!(app.modal.is_none());
    assert_eq!(
        fs::read_to_string(repo.join("file.txt")).unwrap(),
        "base line\nsecond version\n",
        "canceling op restore modal must not modify working copy"
    );

    // 2. Trigger dry-run restore via Enter and confirm with 'y'.
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert_eq!(
        fs::read_to_string(repo.join("file.txt")).unwrap(),
        "base line\n",
        "confirmed op restore must restore working copy to target operation"
    );
    let banner = app.banner.as_ref().expect("info banner after op restore");
    assert!(!banner.is_error, "unexpected error banner: {banner:?}");
    assert!(
        banner.message.contains("restored operation"),
        "expected restored operation banner, got: {}",
        banner.message
    );

    // 3. Filtering to zero matches and pressing 'R' guards cleanly without opening a modal.
    send_key(&mut app, KeyCode::Char('/'));
    type_text(&mut app, "no-such-op-type-xyz");
    send_key(&mut app, KeyCode::Enter);
    assert!(app.filtered_oplog_indices().is_empty());
    send_key(&mut app, KeyCode::Char('R'));
    assert!(app.modal.is_none());
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("no operation selected")));

    let _ = fs::remove_dir_all(&base);
}
