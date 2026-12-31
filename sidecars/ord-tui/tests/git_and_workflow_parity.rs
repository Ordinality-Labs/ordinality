//! End-to-end integration tests for Git sync worker dispatch + cancellation,
//! `merge`/`split`/`revert`/`clean` dry-run confirmations, `Tab::OpLog`, and Stash workflows.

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
use ord_tui::client_ext::SplitOptions;
use ord_tui::modal::{ActiveModal, ConfirmAction, PickerAction};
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
    let base = std::env::temp_dir().join(format!("ord-tui-parity-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).expect("create repo dir");
    fs::create_dir_all(&key_dir).expect("create key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).expect("chmod keys");
    }
    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    (ord, base, repo, key_dir)
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl_key(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn render_to_string(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal.draw(|frame| ui::draw(frame, app)).expect("draw");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn op_log_tab_renders_9_tabs_at_80_cols_and_supports_dry_run_restore() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) = setup_repo("oplog");
    // SAFETY: serialized by ENV_LOCK across this test file.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    fs::write(repo.join("notes.txt"), "v1\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "v1"]);
    fs::write(repo.join("notes.txt"), "v2\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "v2"]);

    let client = OrdClient::new(ord.clone(), repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(10)));

    // Switch to Tab::Oplog with '-'
    app.handle_key(key(KeyCode::Char('-')));
    assert_eq!(app.active_tab, Tab::Oplog);
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(!app.oplog.operations.is_empty());
    assert!(app.oplog_detail.is_some());

    // Verify all 11 compact tab titles fit on an 80x24 terminal.
    let screen = render_to_string(&app, 80, 24);
    for compact in [
        "1:Status", "2:Log", "3:Diff", "4:Blame", "5:Evo", "6:Conf", "7:Agents", "8:Proof",
        "9:PRs", "0:Ws", "-:Ops",
    ] {
        assert!(
            screen.contains(compact),
            "80-col screen missing tab `{compact}`:\n{screen}"
        );
    }

    // Move to the earlier save operation, preview restore, cancel (no mutation), then confirm.
    app.handle_key(key(KeyCode::Char('j')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    let ops_before = app.client.op_log(50).unwrap().operations.len();

    app.handle_key(key(KeyCode::Char('R')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    app.handle_key(key(KeyCode::Char('n')));
    assert!(app.modal.is_none());
    let ops_after_cancel = app.client.op_log(50).unwrap().operations.len();
    assert_eq!(
        ops_before, ops_after_cancel,
        "canceling restore must not mutate repo"
    );

    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    let ops_after_confirm = app.client.op_log(50).unwrap().operations.len();
    assert!(
        ops_after_confirm > ops_before,
        "confirming op restore should record a new operation"
    );

    app.shutdown();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn merge_split_revert_clean_and_stash_require_dry_run_confirmation() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) = setup_repo("workflows");
    // SAFETY: serialized by ENV_LOCK across this test file.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    fs::write(repo.join("a.txt"), "a1\n").unwrap();
    fs::write(repo.join("b.txt"), "b1\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "add a and b"]);

    let client = OrdClient::new(ord.clone(), repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(10)));

    // 1. Split dry-run cancel vs confirm (splitting @-)
    let ops_before = app.client.op_log(50).unwrap().operations.len();
    app.preview_split(SplitOptions {
        revision: Some("@-".to_owned()),
        message: Some("split a".to_owned()),
        paths: vec!["a.txt".to_owned()],
        hunks: Vec::new(),
        expected_tree: None,
        dry_run: true,
    });
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(ops_before, app.client.op_log(50).unwrap().operations.len());

    app.preview_split(SplitOptions {
        revision: Some("@-".to_owned()),
        message: Some("split a".to_owned()),
        paths: vec!["a.txt".to_owned()],
        hunks: Vec::new(),
        expected_tree: None,
        dry_run: true,
    });
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(app.client.op_log(50).unwrap().operations.len() > ops_before);

    // 2. Revert dry-run cancel vs confirm
    let ops_before_revert = app.client.op_log(50).unwrap().operations.len();
    app.preview_revert(vec!["@-".to_owned()]);
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(
        ops_before_revert,
        app.client.op_log(50).unwrap().operations.len()
    );

    app.preview_revert(vec!["@-".to_owned()]);
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(app.client.op_log(50).unwrap().operations.len() > ops_before_revert);

    // 3. Merge dry-run cancel vs confirm
    run_ord(&ord, &repo, &key_dir, &["branch", "create", "feat"]);
    fs::write(repo.join("main.txt"), "main\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "main work"]);
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["switch", "--non-interactive", "feat"],
    );
    fs::write(repo.join("feat.txt"), "feat\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "feat work"]);
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["switch", "--non-interactive", "main"],
    );

    let ops_before_merge = app.client.op_log(50).unwrap().operations.len();
    app.preview_merge(vec!["feat".to_owned()]);
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(
        ops_before_merge,
        app.client.op_log(50).unwrap().operations.len()
    );

    app.preview_merge(vec!["feat".to_owned()]);
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(repo.join("feat.txt").is_file());

    // 4. Clean mode picker: default untracked-only preserves ignored files; explicit ignored deletes them.
    fs::write(repo.join(".gitignore"), "*.tmp\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "add gitignore"]);
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["config", "set", "max_new_file_size", "16"],
    );
    let ignored_file = repo.join("scratch.tmp");
    let untracked_file = repo.join("untracked.txt");
    fs::write(&ignored_file, "ignored temp\n").unwrap();
    fs::write(&untracked_file, "untracked artifact exceeding 16 bytes\n").unwrap();

    // Pressing 'X' opens CleanMode picker with untracked-only selected by default.
    app.handle_key(key(KeyCode::Char('X')));
    match &app.modal {
        Some(ActiveModal::Picker(picker)) => {
            assert_eq!(picker.action, PickerAction::CleanMode);
            assert_eq!(picker.selected, 0);
            assert_eq!(picker.items[0].value, "untracked");
            assert_eq!(picker.items[1].value, "ignored");
        }
        other => panic!("expected CleanMode picker modal, got {other:?}"),
    }
    // Pressing Enter previews untracked-only (`ignored = false`), cancel preserves both files.
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    match &app.modal {
        Some(ActiveModal::Confirm(confirm)) => {
            assert!(matches!(
                confirm.action,
                ConfirmAction::Clean { ignored: false }
            ));
            let joined = confirm.lines.join("\n");
            assert!(joined.contains("untracked.txt"), "lines: {joined}");
            assert!(
                !joined.contains("scratch.tmp"),
                "untracked-only preview must not list ignored file: {joined}"
            );
        }
        other => panic!(
            "expected Clean confirm modal, got {other:?}, banner={:?}",
            app.banner
        ),
    }
    app.handle_key(key(KeyCode::Char('n')));
    assert!(untracked_file.is_file());
    assert!(ignored_file.is_file());

    // Confirming untracked-only deletes untracked.txt while preserving scratch.tmp.
    app.handle_key(key(KeyCode::Char('X')));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(
        !untracked_file.is_file(),
        "confirming untracked-only clean must delete untracked file"
    );
    assert!(
        ignored_file.is_file(),
        "confirming untracked-only clean must preserve ignored file"
    );

    // Selecting the second option ("ignored") shows ignored candidates and deletes them only after 'y'.
    app.handle_key(key(KeyCode::Char('X')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    match &app.modal {
        Some(ActiveModal::Confirm(confirm)) => {
            assert!(matches!(
                confirm.action,
                ConfirmAction::Clean { ignored: true }
            ));
            let joined = confirm.lines.join("\n");
            assert!(
                joined.contains("scratch.tmp"),
                "ignored clean preview must list ignored file: {joined}"
            );
        }
        other => panic!(
            "expected ignored Clean confirm modal, got {other:?}, banner={:?}",
            app.banner
        ),
    }
    app.handle_key(key(KeyCode::Char('n')));
    assert!(
        ignored_file.is_file(),
        "canceling ignored clean must keep ignored file"
    );

    app.handle_key(key(KeyCode::Char('X')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(
        !ignored_file.is_file(),
        "confirming ignored clean must delete ignored file"
    );

    // 5. Stash push, list, apply (dry-run confirm), pop (dry-run confirm), and drop (dry-run confirm) via UI modals.
    let original_a = fs::read_to_string(repo.join("a.txt")).unwrap();
    fs::write(repo.join("a.txt"), "stashed edit\n").unwrap();

    // Push via stash menu -> text prompt -> background write mutation
    app.handle_key(key(KeyCode::Char('z')));
    app.handle_key(key(KeyCode::Enter)); // Push
    for ch in "wip".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert_eq!(app.client.stash_list().unwrap().stashes.len(), 1);
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), original_a);

    // Apply via stash menu -> background stash_list -> dry-run confirm -> cancel leaves working copy & stash intact
    app.handle_key(key(KeyCode::Char('z')));
    app.handle_key(key(KeyCode::Char('j'))); // Pop
    app.handle_key(key(KeyCode::Char('j'))); // Apply
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    app.handle_key(key(KeyCode::Enter)); // Select first stash -> dry-run preview
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::StashApply { .. })
    ));
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), original_a);
    assert_eq!(app.client.stash_list().unwrap().stashes.len(), 1);

    // Confirm Apply -> working copy gets stashed edit, stash is kept
    app.handle_key(key(KeyCode::Char('z')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert_eq!(
        fs::read_to_string(repo.join("a.txt")).unwrap(),
        "stashed edit\n"
    );
    assert_eq!(app.client.stash_list().unwrap().stashes.len(), 1);

    // Restore a.txt, then Pop via stash menu -> dry-run confirm -> Esc cancels cleanly -> y pops & drops
    run_ord(&ord, &repo, &key_dir, &["restore", "--", "a.txt"]);
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), original_a);

    app.handle_key(key(KeyCode::Char('z')));
    app.handle_key(key(KeyCode::Char('j'))); // Pop
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::StashPop { .. })
    ));
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), original_a);
    assert_eq!(app.client.stash_list().unwrap().stashes.len(), 1);

    app.handle_key(key(KeyCode::Char('z')));
    app.handle_key(key(KeyCode::Char('j'))); // Pop
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert_eq!(
        fs::read_to_string(repo.join("a.txt")).unwrap(),
        "stashed edit\n"
    );
    assert!(app.client.stash_list().unwrap().stashes.is_empty());

    // Push again and Drop via stash menu -> dry-run confirm cancel keeps stash, 'y' drops it
    app.handle_key(key(KeyCode::Char('z')));
    app.handle_key(key(KeyCode::Enter)); // Push
    app.handle_key(key(KeyCode::Enter)); // empty message
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert_eq!(app.client.stash_list().unwrap().stashes.len(), 1);

    app.handle_key(key(KeyCode::Char('z')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j'))); // Drop
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::StashDrop { .. })
    ));
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.client.stash_list().unwrap().stashes.len(), 1);

    app.handle_key(key(KeyCode::Char('z')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j'))); // Drop
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(app.client.stash_list().unwrap().stashes.is_empty());

    app.shutdown();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn git_remote_commands_dispatch_on_worker_pool_and_support_cancellation() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) = setup_repo("git-worker");
    // SAFETY: serialized by ENV_LOCK across this test file.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    let remote_dir = base.join("remote.git");
    let git_init = Command::new("git")
        .args(["init", "--bare"])
        .arg(&remote_dir)
        .output()
        .expect("git init --bare");
    assert!(git_init.status.success());

    fs::write(repo.join("hello.txt"), "hello\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "init hello"]);

    let client = OrdClient::new(ord.clone(), repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(10)));

    // Open `y` Git menu: verify Git Colocate entry does not advertise `--dry-run`,
    // confirm modal explains idempotent colocate without `--dry-run`, and confirms on worker.
    app.handle_key(key(KeyCode::Char('y')));
    match &app.modal {
        Some(ActiveModal::Picker(picker)) => {
            assert_eq!(picker.action, PickerAction::GitMenu);
            let colocate = picker
                .items
                .iter()
                .find(|item| item.value == "colocate")
                .expect("expected colocate item in Git menu");
            assert!(
                !colocate.label.contains("--dry-run") && !colocate.label.contains("dry-run"),
                "colocate menu label must not mention dry-run: {}",
                colocate.label
            );
            assert!(
                !colocate.detail.contains("--dry-run") && !colocate.detail.contains("dry-run"),
                "colocate menu detail must not mention dry-run: {}",
                colocate.detail
            );
        }
        other => panic!("expected Git menu picker, got {other:?}"),
    }
    // Navigate to "colocate" (index 4) and open confirmation modal
    for _ in 0..4 {
        app.handle_key(key(KeyCode::Down));
    }
    app.handle_key(key(KeyCode::Enter));
    match &app.modal {
        Some(ActiveModal::Confirm(confirm)) => {
            assert!(matches!(confirm.action, ConfirmAction::GitColocate));
            assert!(!confirm.title.contains("dry-run"));
            assert!(!confirm.header.contains("dry-run"));
            assert!(confirm.lines.iter().all(|l| !l.contains("dry-run")));
        }
        other => panic!("expected GitColocate confirm modal, got {other:?}"),
    }
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(repo.join(".git").exists());
    assert!(
        app.banner
            .as_ref()
            .is_some_and(|b| !b.is_error && b.message.contains("git colocate complete")),
        "unexpected banner: {:?}",
        app.banner
    );

    // Configure origin remote and set upstream tracking via git push -u
    let add_remote = Command::new("git")
        .current_dir(&repo)
        .args(["remote", "add", "origin"])
        .arg(&remote_dir)
        .output()
        .expect("git remote add");
    assert!(add_remote.status.success());

    // Sync via background worker (`y` -> Git Sync -> canonical request_git_sync)
    app.request_git_sync();
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(
        app.banner
            .as_ref()
            .is_some_and(|b| !b.is_error && b.message.contains("git sync complete")),
        "unexpected banner: {:?}",
        app.banner
    );

    // Push dry-run via unified push picker -> confirm modal -> apply via background worker
    app.open_push_picker();
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if p.action == PickerAction::PushMode
    ));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(
        matches!(app.modal, Some(ActiveModal::Confirm(_))),
        "expected push confirm modal, banner={:?}",
        app.banner
    );
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(
        app.banner.as_ref().is_some_and(|b| !b.is_error
            && (b.message.contains("pushed to 'origin'")
                || b.message.contains("already up to date"))),
        "unexpected banner: {:?}",
        app.banner
    );

    // Fetch via unified background worker (`ord git fetch --prune`)
    app.request_remote_fetch();
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(
        app.banner
            .as_ref()
            .is_some_and(|b| !b.is_error && b.message.contains("fetched")),
        "unexpected banner: {:?}",
        app.banner
    );

    // Pull dry-run via unified pull picker -> confirm modal -> cancel via Esc
    app.open_pull_picker();
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if p.action == PickerAction::PullMode
    ));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(
        matches!(app.modal, Some(ActiveModal::Confirm(_))),
        "expected pull confirm modal, banner={:?}",
        app.banner
    );
    app.handle_key(key(KeyCode::Esc));
    assert!(app.modal.is_none());

    // Ctrl+x cancellation feedback when a Git request is dispatched via unified remote slot
    app.request_git_sync();
    app.handle_key(ctrl_key('x'));
    assert!(!app.has_in_flight_remote());
    assert!(
        app.banner
            .as_ref()
            .is_some_and(|b| b.message.contains("cancelled in-flight remote request")),
        "expected cancellation banner, got: {:?}",
        app.banner
    );

    // Esc cancellation also cancels GitColocate dispatched on CancelSlot::RemoteSync
    app.dispatch_git_colocate();
    assert!(app.has_in_flight_remote());
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.has_in_flight_remote());
    assert!(
        app.banner
            .as_ref()
            .is_some_and(|b| b.message.contains("cancelled in-flight remote request")),
        "expected cancellation banner, got: {:?}",
        app.banner
    );

    app.shutdown();
    let _ = fs::remove_dir_all(&base);
}
