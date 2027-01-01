//! Targeted tests for lazy dirty-tab invalidation, SwitchBranch status guard,
//! describe pre-fill/empty guard, resolve --take confirmation, and scrollable ConfirmModal.

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use crossterm::event::KeyCode;

use common::input::{send_key, type_text};
use common::process::setup_repo_with_initial_commit;
use common::render::render_at;
use ord_tui::app::{App, Tab, TabLoadState};
use ord_tui::client::OrdClient;
use ord_tui::modal::{ActiveModal, ConfirmAction, ConfirmModal};

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn mutation_lazily_invalidates_other_tabs_preserves_diff_label_and_syncs_status_on_switch() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) =
        setup_repo_with_initial_commit("lazy-inval", "file.txt", "base line\n", "initial commit");
    // SAFETY: serialized by ENV_LOCK across tests in this integration binary.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }
    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    // Set a custom diff_target_label while visiting Log.
    app.diff_target_label = "revision abcdef123456".to_owned();
    app.select_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.loaded_tabs[Tab::Status.index()]);
    assert!(app.loaded_tabs[Tab::Log.index()]);

    // Select the saved initial commit on Tab::Log and create a branch there.
    let init_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("initial commit"))
        .expect("find initial commit");
    app.log_selected = init_idx;
    send_key(&mut app, KeyCode::Char('n'));
    type_text(&mut app, "topic");
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        !app.banner.as_ref().is_some_and(|b| b.is_error),
        "branch create should succeed, banner: {:?}",
        app.banner
    );

    // Only Tab::Log (active) should be loaded; all other tabs must be invalidated (false / Dirty).
    assert!(app.loaded_tabs[Tab::Log.index()]);
    assert_eq!(app.tab_states[Tab::Log.index()], TabLoadState::Loaded);
    for tab in Tab::ALL.iter().copied().filter(|&t| t != Tab::Log) {
        assert!(
            !app.loaded_tabs[tab.index()],
            "tab {tab:?} should be invalidated after mutation on Log"
        );
        assert_eq!(
            app.tab_states[tab.index()],
            TabLoadState::Dirty,
            "tab {tab:?} should be marked Dirty after mutation on Log"
        );
    }
    // diff_target_label must remain intact when Tab::Diff is not active.
    assert_eq!(app.diff_target_label, "revision abcdef123456");

    // Dirty the working copy while staying on Tab::Log (Tab::Status is still Dirty/stale).
    assert!(app.status.changes.is_empty());
    fs::write(repo.join("file.txt"), "base line\ndirty edit\n").expect("dirty file.txt");

    // Press 'c' on Tab::Log to switch to 'topic'.
    // SwitchBranch must refresh Status in the background before checking changes.is_empty(), opening the Carry/Discard picker.
    send_key(&mut app, KeyCode::Char('c'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    if let Some(ActiveModal::Picker(ref picker)) = app.modal
        && let Some(target_idx) = picker.items.iter().position(|i| i.value == "topic")
    {
        while let Some(ActiveModal::Picker(ref p)) = app.modal
            && p.selected != target_idx
        {
            if p.selected < target_idx {
                send_key(&mut app, KeyCode::Char('j'));
            } else {
                send_key(&mut app, KeyCode::Char('k'));
            }
        }
    }
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        matches!(app.modal, Some(ActiveModal::Picker(_))),
        "expected Carry/Discard dirty-strategy picker after async status refresh"
    );
    assert!(app.loaded_tabs[Tab::Status.index()]);
    assert!(!app.status.changes.is_empty());
    let screen = render_at(&app, 120, 32);
    assert!(screen.contains("Working Copy Has Changes"));
    send_key(&mut app, KeyCode::Esc);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn describe_prefills_on_log_and_status_and_rejects_empty_submission() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) =
        setup_repo_with_initial_commit("desc-guard", "file.txt", "base line\n", "initial commit");
    // SAFETY: serialized by ENV_LOCK across tests in this integration binary.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }
    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    // Describe working copy (@) from Status tab: first set a non-empty description.
    send_key(&mut app, KeyCode::Char('d'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    type_text(&mut app, "wip working copy");
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    // Re-opening describe on Status tab (while Log is Dirty) pre-fills "wip working copy".
    send_key(&mut app, KeyCode::Char('d'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let prefilled_len = match app.modal {
        Some(ActiveModal::TextPrompt(ref prompt)) => {
            assert_eq!(prompt.input, "wip working copy");
            prompt.input.len()
        }
        _ => panic!("expected TextPrompt modal on Status tab"),
    };
    for _ in 0..prefilled_len {
        send_key(&mut app, KeyCode::Backspace);
    }
    // Submitting whitespace-only must be rejected without wiping the description.
    type_text(&mut app, "   ");
    send_key(&mut app, KeyCode::Enter);
    assert!(app.modal.is_none());
    assert!(app
        .banner
        .as_ref()
        .expect("cancel banner")
        .message
        .contains("description cannot be empty"));

    // Verify description is still intact on Tab::Log and pre-fills there as well.
    app.select_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let wc_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.working_copy)
        .expect("working copy in log");
    assert_eq!(app.log.revisions[wc_idx].description, "wip working copy");
    app.log_selected = wc_idx;
    send_key(&mut app, KeyCode::Char('d'));
    if let Some(ActiveModal::TextPrompt(ref prompt)) = app.modal {
        assert_eq!(prompt.input, "wip working copy");
    } else {
        panic!("expected TextPrompt modal on Log tab");
    }
    send_key(&mut app, KeyCode::Esc);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn confirm_modal_pins_prompt_and_scrolls_long_plans() {
    let client = OrdClient::new(
        PathBuf::from("ord-nonexistent"),
        PathBuf::from("/tmp/repo"),
        "5s".to_owned(),
    );
    let mut app = App::new_offline(client, None);

    let plan_lines: Vec<String> = (1..=50)
        .map(|i| format!("  - [restore] src/module_{i:02}.rs"))
        .collect();
    let prompt_text = "Press [y] to execute `ord restore --json`, or [n]/[Esc] to cancel.";

    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: " Confirm Restore ".to_owned(),
        header: "Dry-Run Preview: ord restore -- all".to_owned(),
        lines: plan_lines,
        confirm_prompt: prompt_text.to_owned(),
        scroll: 0,
        action: ConfirmAction::Restore {
            path: Some("all".to_owned()),
            hunks: Vec::new(),
            expected_tree: None,
        },
    }));

    // At scroll = 0 on an 80x24 terminal, header, first line, and pinned prompt are all visible.
    let top_screen = render_at(&app, 100, 24);
    assert!(
        top_screen.contains("Dry-Run Preview: ord restore -- all"),
        "header must be visible:\n{top_screen}"
    );
    assert!(
        top_screen.contains("src/module_01.rs"),
        "first plan line must be visible at top:\n{top_screen}"
    );
    assert!(
        top_screen.contains(prompt_text),
        "confirm_prompt must stay pinned at bottom:\n{top_screen}"
    );
    assert!(
        !top_screen.contains("src/module_50.rs"),
        "line 50 should be scrolled below the fold initially:\n{top_screen}"
    );

    // Scroll down with j / Down / PageDown.
    send_key(&mut app, KeyCode::Char('j'));
    send_key(&mut app, KeyCode::Down);
    send_key(&mut app, KeyCode::PageDown);
    send_key(&mut app, KeyCode::PageDown);
    send_key(&mut app, KeyCode::PageDown);
    send_key(&mut app, KeyCode::PageDown);
    if let Some(ActiveModal::Confirm(ref confirm)) = app.modal {
        assert_eq!(confirm.scroll, 40);
    } else {
        panic!("expected Confirm modal to remain open");
    }

    let bottom_screen = render_at(&app, 100, 24);
    assert!(
        bottom_screen.contains("Dry-Run Preview: ord restore -- all"),
        "header must remain pinned after scrolling:\n{bottom_screen}"
    );
    assert!(
        bottom_screen.contains("src/module_50.rs"),
        "line 50 must be visible after scrolling down:\n{bottom_screen}"
    );
    assert!(
        bottom_screen.contains(prompt_text),
        "confirm_prompt must stay pinned at bottom after scrolling:\n{bottom_screen}"
    );

    // Scroll back up with PageUp / Up / k.
    send_key(&mut app, KeyCode::PageUp);
    send_key(&mut app, KeyCode::Up);
    send_key(&mut app, KeyCode::Char('k'));
    if let Some(ActiveModal::Confirm(ref confirm)) = app.modal {
        assert_eq!(confirm.scroll, 28);
    } else {
        panic!("expected Confirm modal to remain open");
    }
}
