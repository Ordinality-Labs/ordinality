//! End-to-end state-machine and CLI integration tests for daily VCS mutations in `ord-tui`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::modal::{
    ActiveModal, PickerAction, PickerItem, PickerModal, PromptAction, TextPromptModal,
};
use ord_tui::sanitize::is_unsafe_display_char;
use ord_tui::ui;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn ord_binary() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("sidecars/ord-tui is two levels below repo root");
    let exe_name = if cfg!(windows) { "ord.exe" } else { "ord" };
    let debug_bin = repo_root.join("target").join("debug").join(exe_name);
    assert!(
        debug_bin.is_file(),
        "expected built ord binary at {} (run `cargo build --locked -p pqvcs-cli --bin ord`)",
        debug_bin.display()
    );
    debug_bin
}

fn run_ord(ord: &Path, cwd: &Path, key_dir: &Path, args: &[&str]) {
    let out = Command::new(ord)
        .current_dir(cwd)
        .env("PQVCS_KEY_DIR", key_dir)
        .args(args)
        .output()
        .expect("spawn ord");
    assert!(
        out.status.success(),
        "ord {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn setup_repo(name: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let ord = ord_binary();
    let base = std::env::temp_dir().join(format!("ord-tui-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).expect("create repo dir");
    fs::create_dir_all(&key_dir).expect("create key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 700 key_dir");
    }
    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("file.txt"), "base line\n").expect("write file.txt");
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial commit"]);
    // SAFETY: serialized by ENV_LOCK across tests in this integration binary.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }
    (ord, base, repo, key_dir)
}

fn send_key(app: &mut App, code: KeyCode) {
    app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
}

fn type_text(app: &mut App, text: &str) {
    for ch in text.chars() {
        app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
}

fn render_to_string(app: &App) -> String {
    let backend = TestBackend::new(140, 36);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            let sym = buffer[(x, y)].symbol();
            assert!(
                !sym.chars().any(is_unsafe_display_char),
                "unsafe display char at ({x}, {y}): {sym:?}"
            );
            out.push_str(sym);
        }
        out.push('\n');
    }
    out
}

#[test]
fn save_describe_restore_undo_redo_and_revset_filter_workflow() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, _key_dir) = setup_repo("mut-basic");
    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    // Modify file.txt and refresh
    fs::write(repo.join("file.txt"), "base line\nchanged line\n").expect("modify file");
    app.refresh_all();
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.status.changes.len(), 1);

    // 1. Restore dry-run preview + Esc cancel leaves file modified
    app.active_tab = Tab::Status;
    send_key(&mut app, KeyCode::Char('x'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let restore_modal = render_to_string(&app);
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
    app.refresh_all();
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
    let prompt_screen = render_to_string(&app);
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
        "refresh_all should mark Log dirty so visiting it loads newly saved commit"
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

    // 5. Log revset filter ('/') and invalid revset error banner
    send_key(&mut app, KeyCode::Char('/'));
    type_text(&mut app, "@-..@");
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.log_revset.as_deref(), Some("@-..@"));
    assert_eq!(app.log.revisions.len(), 1);
    let filtered_screen = render_to_string(&app);
    assert!(filtered_screen.contains("[revset: @-..@]"));

    // Invalid revset surfaces structured error banner without losing prior filter
    send_key(&mut app, KeyCode::Char('/'));
    type_text(&mut app, "((invalid");
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let banner = app.banner.as_ref().expect("error banner expected");
    assert!(banner.is_error);
    assert_eq!(app.log_revset.as_deref(), Some("@-..@"));

    // Clear revset filter by submitting empty string
    send_key(&mut app, KeyCode::Char('/'));
    for _ in 0..5 {
        send_key(&mut app, KeyCode::Backspace); // clears '@-..@'
    }
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.log_revset.is_none());
    assert!(app.log.revisions.len() >= 2);

    // 6. Global undo ('u' outside Tab::Agents) and redo ('U') with dry-run confirmation
    app.select_tab(Tab::Status);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    send_key(&mut app, KeyCode::Char('u'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let undo_screen = render_to_string(&app);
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
    let redo_screen = render_to_string(&app);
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
    let (ord, base, repo, _key_dir) = setup_repo("mut-branch");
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
    let branches = app.client.branch_list().expect("branch list");
    assert!(branches.branches.iter().any(|b| b.name == "feature"));

    // 2. Switch to 'feature' via 'c' picker -> dry-run confirm -> 'y'
    send_key(&mut app, KeyCode::Char('c'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    let picker_screen = render_to_string(&app);
    assert!(picker_screen.contains("Switch Branch"));
    // Move selection to 'feature'
    if let Some(ActiveModal::Picker(ref picker)) = app.modal
        && let Some(target_idx) = picker.items.iter().position(|i| i.value == "feature")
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
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let sw_screen = render_to_string(&app);
    assert!(sw_screen.contains("Dry-Run Preview: ord switch"));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    let branches = app.client.branch_list().expect("branch list after switch");
    assert_eq!(branches.head.branch.as_deref(), Some("feature"));

    // 3. Make two commits on feature, squash second into first via 'S' on Log tab
    fs::write(repo.join("feat.txt"), "part 1\n").expect("write feat 1");
    app.client.save("feat part 1", false).expect("save part 1");
    fs::write(repo.join("feat.txt"), "part 1\npart 2\n").expect("write feat 2");
    app.client.save("feat part 2", false).expect("save part 2");
    app.refresh_all();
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
    assert!(matches!(app.modal, Some(ActiveModal::TextPrompt(_))));
    type_text(&mut app, &part1_rev);
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let squash_screen = render_to_string(&app);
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
    type_text(&mut app, &init_rev);
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let rebase_screen = render_to_string(&app);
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
                send_key(&mut app, KeyCode::Char('j'));
            } else {
                send_key(&mut app, KeyCode::Char('k'));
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
    app.refresh_all();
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
                send_key(&mut app, KeyCode::Char('j'));
            } else {
                send_key(&mut app, KeyCode::Char('k'));
            }
        }
    }
    send_key(&mut app, KeyCode::Enter);
    // Should open the dirty-strategy picker (Carry vs Discard)
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    let strat_screen = render_to_string(&app);
    assert!(strat_screen.contains("Working Copy Has Changes"));
    // Choose Discard (second item)
    send_key(&mut app, KeyCode::Char('j'));
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let discard_screen = render_to_string(&app);
    assert!(discard_screen.contains("--discard"));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    let branches = app
        .client
        .branch_list()
        .expect("branch list after switch to main");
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
                send_key(&mut app, KeyCode::Char('j'));
            } else {
                send_key(&mut app, KeyCode::Char('k'));
            }
        }
    }
    send_key(&mut app, KeyCode::Enter);
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    let branches = app.client.branch_list().expect("branch list after delete");
    assert!(!branches.branches.iter().any(|b| b.name == "feature"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn conflict_resolution_take_and_mark_resolved_workflow() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) = setup_repo("mut-conflict");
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
    let take_screen = render_to_string(&app);
    assert!(take_screen.contains("Resolve Conflict (--take)"));
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let take_confirm_screen = render_to_string(&app);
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
    app.refresh_all();
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.conflicts.conflicts.len(), 1);
    fs::write(repo.join("file.txt"), "manually merged version\n").expect("write manual merge");

    send_key(&mut app, KeyCode::Char('m'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let mark_screen = render_to_string(&app);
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
    let prompt_screen = render_to_string(&app);
    assert!(prompt_screen.contains("\\x1b"));
    assert!(prompt_screen.contains("\\xe2\\x80\\xae"));

    app.modal = Some(ActiveModal::Picker(PickerModal {
        title: format!(" Picker {payload} "),
        subtitle: format!("Sub {payload}"),
        items: vec![PickerItem {
            label: format!("lbl_{payload}"),
            detail: format!("det_{payload}"),
            value: "v".to_owned(),
        }],
        selected: 0,
        action: PickerAction::SwitchBranch,
    }));
    let picker_screen = render_to_string(&app);
    assert!(picker_screen.contains("\\x1b"));
    assert!(picker_screen.contains("\\xe2\\x80\\xae"));

    // Help modal renders cleanly with new keybindings
    app.modal = None;
    app.show_help = true;
    let help_screen = render_to_string(&app);
    assert!(help_screen.contains("ord save --non-interactive"));
    assert!(help_screen.contains("ord log -r"));
    assert!(help_screen.contains("ord op restore"));
}

#[test]
fn oplog_tab_filters_previews_and_restores_operation_with_dry_run_confirm_and_cancel() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, _key_dir) = setup_repo("mut-oplog-restore");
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
    let oplog_screen = render_to_string(&app);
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
    let dry_run_screen = render_to_string(&app);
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
