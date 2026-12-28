//! End-to-end integration tests for `ord-tui` write modals, dry-run previews,
//! `Esc` cancellation, `--version --json`, and `OrdClient` write wrappers.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::modal::WriteModal;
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

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn type_str(app: &mut App, s: &str) {
    for ch in s.chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
}

fn render_safe(app: &App) -> String {
    let backend = TestBackend::new(120, 32);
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
    fs::write(repo.join("a.txt"), "base\n").expect("write a.txt");
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "base commit"]);
    // SAFETY: serialized by ENV_LOCK across tests in this integration binary.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }
    (ord, base, repo, key_dir)
}

#[test]
fn version_and_version_json_work_without_tty() {
    let bin = env!("CARGO_BIN_EXE_ord-tui");

    let plain = Command::new(bin)
        .arg("--version")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn ord-tui --version");
    assert!(
        plain.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&plain.stderr)
    );
    let plain_out = String::from_utf8_lossy(&plain.stdout);
    assert!(
        plain_out.starts_with("ord-tui "),
        "unexpected plain version: {plain_out:?}"
    );

    let json = Command::new(bin)
        .args(["--version", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn ord-tui --version --json");
    assert!(
        json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json.stderr)
    );
    let json_out = String::from_utf8_lossy(&json.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(json_out.trim()).expect("valid JSON envelope");
    assert_eq!(parsed["schema"], "ordinality.tui.v1");
    assert_eq!(parsed["command"], "version");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["data"]["product"], "ord-tui");
    assert_eq!(parsed["data"]["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn daily_save_describe_branch_switch_and_restore_workflows() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, _key_dir) = setup_repo("daily-writes");
    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client.clone(), None);

    // Modify a.txt and test `x` (restore) with dry-run preview + Esc cancel, then confirm.
    fs::write(repo.join("a.txt"), "temporary edit\n").expect("edit a.txt");
    app.refresh_status();
    assert_eq!(app.status.changes.len(), 1);

    app.handle_key(key(KeyCode::Char('x')));
    assert!(matches!(
        app.write_modal,
        Some(WriteModal::ConfirmPreview(_))
    ));
    let preview_screen = render_safe(&app);
    assert!(preview_screen.contains("Dry-Run Preview: ord restore"));
    assert!(preview_screen.contains("a.txt"));

    // Esc cancels without restoring the file.
    app.handle_key(key(KeyCode::Esc));
    assert!(app.write_modal.is_none());
    assert_eq!(
        fs::read_to_string(repo.join("a.txt")).unwrap(),
        "temporary edit\n"
    );
    assert!(app
        .banner
        .as_ref()
        .unwrap()
        .message
        .contains("restore canceled"));

    // Confirm restore with 'y'.
    app.handle_key(key(KeyCode::Char('x')));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.write_modal.is_none());
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "base\n");
    assert!(app.banner.as_ref().unwrap().message.contains("restored"));

    // Now edit a.txt and save via `s` modal.
    fs::write(repo.join("a.txt"), "saved v2\n").expect("edit a.txt");
    app.refresh_status();
    app.handle_key(key(KeyCode::Char('s')));
    assert!(matches!(app.write_modal, Some(WriteModal::TextInput(_))));
    type_str(&mut app, "feat: v2");
    let save_modal = render_safe(&app);
    assert!(save_modal.contains("feat: v2"));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.write_modal.is_none());
    assert!(app.status.changes.is_empty());
    assert!(app
        .banner
        .as_ref()
        .unwrap()
        .message
        .contains("saved change"));

    // Switch to Log tab and describe the saved commit via `d` modal.
    app.select_tab(Tab::Log);
    let idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("feat: v2"))
        .expect("saved commit in log");
    app.log_selected = idx;
    app.handle_key(key(KeyCode::Char('d')));
    assert!(matches!(app.write_modal, Some(WriteModal::TextInput(_))));
    // Clear prefilled text and type updated description.
    for _ in 0..16 {
        app.handle_key(key(KeyCode::Backspace));
    }
    type_str(&mut app, "feat: v2 updated");
    app.handle_key(key(KeyCode::Enter));
    assert!(app.write_modal.is_none());
    assert!(app
        .log
        .revisions
        .iter()
        .any(|r| r.description.contains("feat: v2 updated")));

    // Create branch `feature-a` via `B` modal.
    app.handle_key(key(KeyCode::Char('B')));
    assert!(matches!(app.write_modal, Some(WriteModal::TextInput(_))));
    type_str(&mut app, "feature-a");
    app.handle_key(key(KeyCode::Enter));
    assert!(app.write_modal.is_none());
    let branches = client.branch_list().expect("branch list");
    assert!(branches.branches.iter().any(|b| b.name == "feature-a"));

    // Clean switch to `feature-a` via `w` picker.
    app.handle_key(key(KeyCode::Char('w')));
    assert!(matches!(app.write_modal, Some(WriteModal::Picker(_))));
    if let Some(WriteModal::Picker(ref mut picker)) = app.write_modal {
        picker.selected = picker
            .items
            .iter()
            .position(|i| i.value == "feature-a")
            .expect("feature-a in picker");
    }
    let picker_screen = render_safe(&app);
    assert!(picker_screen.contains("feature-a"));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.write_modal.is_none());
    let branches_after = client.branch_list().expect("branch list after switch");
    assert_eq!(branches_after.head.branch.as_deref(), Some("feature-a"));

    // Dirty switch: edit a.txt, press `w`, pick `main`, choose `--discard`, see dry-run preview, Esc cancels.
    fs::write(repo.join("a.txt"), "dirty edit\n").expect("dirty edit");
    app.refresh_status();
    app.handle_key(key(KeyCode::Char('w')));
    if let Some(WriteModal::Picker(ref mut picker)) = app.write_modal {
        picker.selected = picker
            .items
            .iter()
            .position(|i| i.value == "main")
            .expect("main in picker");
    }
    app.handle_key(key(KeyCode::Enter));
    // Now on dirty strategy picker; move down to --discard and press Enter.
    assert!(matches!(app.write_modal, Some(WriteModal::Picker(_))));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        app.write_modal,
        Some(WriteModal::ConfirmPreview(_))
    ));
    let dirty_preview = render_safe(&app);
    assert!(dirty_preview.contains("Dry-Run Preview: ord switch --discard"));
    // Confirm dirty switch with 'y'.
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.write_modal.is_none());
    let branches_final = client.branch_list().expect("branch list");
    assert_eq!(branches_final.head.branch.as_deref(), Some("main"));

    // Delete `feature-a` via `D` picker + confirmation modal.
    app.handle_key(key(KeyCode::Char('D')));
    if let Some(WriteModal::Picker(ref mut picker)) = app.write_modal {
        picker.selected = picker
            .items
            .iter()
            .position(|i| i.value == "feature-a")
            .expect("feature-a in delete picker");
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        app.write_modal,
        Some(WriteModal::ConfirmPreview(_))
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.write_modal.is_none());
    let branches_deleted = client.branch_list().expect("branch list");
    assert!(!branches_deleted
        .branches
        .iter()
        .any(|b| b.name == "feature-a"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn history_rewrites_require_dry_run_preview_for_squash_rebase_and_abandon() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) = setup_repo("history-rewrites");

    // Create two stacked commits on top of base commit.
    fs::write(repo.join("b.txt"), "commit one\n").expect("write b.txt");
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "commit one"]);
    fs::write(repo.join("c.txt"), "commit two\n").expect("write c.txt");
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "commit two"]);

    let client = OrdClient::new(ord.clone(), repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    app.select_tab(Tab::Log);

    // 1. Squash `commit two` into `commit one` with dry-run preview + Esc cancel, then confirm.
    let c2_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("commit two"))
        .expect("commit two in log");
    app.log_selected = c2_idx;
    app.handle_key(key(KeyCode::Char('S')));
    assert!(matches!(app.write_modal, Some(WriteModal::TextInput(_))));
    type_str(&mut app, "squashed one+two");
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        app.write_modal,
        Some(WriteModal::ConfirmPreview(_))
    ));
    let sq_preview = render_safe(&app);
    assert!(sq_preview.contains("Dry-Run Preview: ord squash"));

    // Cancel with Esc -> commit two still exists.
    app.handle_key(key(KeyCode::Esc));
    assert!(app.write_modal.is_none());
    app.refresh_log();
    assert!(app
        .log
        .revisions
        .iter()
        .any(|r| r.description.contains("commit two")));

    // Re-open squash and confirm with 'y'.
    app.log_selected = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("commit two"))
        .unwrap();
    app.handle_key(key(KeyCode::Char('S')));
    type_str(&mut app, "squashed one+two");
    app.handle_key(key(KeyCode::Enter));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.write_modal.is_none());
    assert!(app
        .log
        .revisions
        .iter()
        .any(|r| r.description.contains("squashed one+two")));

    // 2. Create another commit and rebase it onto `base commit` with dry-run preview + confirm.
    fs::write(repo.join("d.txt"), "commit to rebase\n").expect("write d.txt");
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "to rebase"]);
    app.refresh_log();
    let rebase_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("to rebase"))
        .expect("to rebase in log");
    let base_rev = app
        .log
        .revisions
        .iter()
        .find(|r| r.description.contains("base commit"))
        .expect("base commit in log")
        .revision
        .clone();

    app.log_selected = rebase_idx;
    app.handle_key(key(KeyCode::Char('R')));
    assert!(matches!(app.write_modal, Some(WriteModal::Picker(_))));
    if let Some(WriteModal::Picker(ref mut picker)) = app.write_modal {
        picker.selected = picker
            .items
            .iter()
            .position(|i| i.value == base_rev)
            .expect("base rev in rebase picker");
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        app.write_modal,
        Some(WriteModal::ConfirmPreview(_))
    ));
    let rb_preview = render_safe(&app);
    assert!(rb_preview.contains("Dry-Run Preview: ord rebase"));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.write_modal.is_none());
    assert!(app.banner.as_ref().unwrap().message.contains("rebased"));

    // 3. Abandon `to rebase` with dry-run preview + Esc cancel, then confirm.
    let abandon_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("to rebase"))
        .expect("to rebase still in log");
    app.log_selected = abandon_idx;
    app.handle_key(key(KeyCode::Char('A')));
    assert!(matches!(
        app.write_modal,
        Some(WriteModal::ConfirmPreview(_))
    ));
    let ab_preview = render_safe(&app);
    assert!(ab_preview.contains("Dry-Run Preview: ord abandon"));

    // Esc cancels -> revision still present.
    app.handle_key(key(KeyCode::Esc));
    assert!(app.write_modal.is_none());
    app.refresh_log();
    assert!(app
        .log
        .revisions
        .iter()
        .any(|r| r.description.contains("to rebase")));

    // Confirm abandon with 'y'.
    app.log_selected = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("to rebase"))
        .unwrap();
    app.handle_key(key(KeyCode::Char('A')));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.write_modal.is_none());
    assert!(app.banner.as_ref().unwrap().message.contains("abandoned"));
    assert!(!app
        .log
        .revisions
        .iter()
        .any(|r| r.description.contains("to rebase")));

    // Verify Help overlay renders all new write keybindings and Ctrl+C quits from a write modal.
    app.handle_key(key(KeyCode::Char('?')));
    let help_screen = render_safe(&app);
    assert!(help_screen.contains("Write Actions"));
    assert!(help_screen.contains("ord save -m"));
    app.handle_key(key(KeyCode::Esc));

    app.open_save_modal();
    app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert!(app.should_quit, "Ctrl+C must quit from active write modal");

    let _ = fs::remove_dir_all(&base);
}
