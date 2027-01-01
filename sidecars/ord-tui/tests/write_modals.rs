//! End-to-end integration tests for `ord-tui --version --json` and `ord abandon` modal workflows.

mod common;

use std::fs;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use common::input::key;
use common::process::{run_ord, setup_repo_with_initial_commit};
use common::render::render_safe;
use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::modal::ActiveModal;

static ENV_LOCK: Mutex<()> = Mutex::new(());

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
fn abandon_modal_dry_run_cancel_confirm_and_ctrl_c_quit() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) =
        setup_repo_with_initial_commit("abandon-modal", "a.txt", "base\n", "base commit");
    // SAFETY: serialized by ENV_LOCK across tests in this integration binary.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    fs::write(repo.join("b.txt"), "to abandon\n").expect("write b.txt");
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "to abandon"]);

    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    app.select_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    let abandon_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("to abandon"))
        .expect("to abandon in log");
    app.log_selected = abandon_idx;

    // Press 'A' to open dry-run preview modal (loads asynchronously).
    app.handle_key(key(KeyCode::Char('A')));
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let preview = render_safe(&app);
    assert!(preview.contains("Dry-Run Preview: ord abandon"));

    // Press Esc to cancel — revision must remain in log.
    app.handle_key(key(KeyCode::Esc));
    assert!(app.modal.is_none());
    app.refresh_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app
        .log
        .revisions
        .iter()
        .any(|r| r.description.contains("to abandon")));

    // Press 'A' then 'y' to confirm abandon.
    app.log_selected = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("to abandon"))
        .unwrap();
    app.handle_key(key(KeyCode::Char('A')));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert!(app
        .banner
        .as_ref()
        .expect("info banner")
        .message
        .contains("abandoned"));
    assert!(!app
        .log
        .revisions
        .iter()
        .any(|r| r.description.contains("to abandon")));

    // Help overlay documents Abandon and Ctrl+C quits from an active modal.
    app.handle_key(key(KeyCode::Char('?')));
    let help_screen = render_safe(&app);
    assert!(help_screen.contains("Abandon"));
    app.handle_key(key(KeyCode::Esc));

    app.handle_key(key(KeyCode::Char('s')));
    assert!(matches!(app.modal, Some(ActiveModal::TextPrompt(_))));
    app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert!(app.should_quit, "Ctrl+C must quit from active modal");

    let _ = fs::remove_dir_all(&base);
}
