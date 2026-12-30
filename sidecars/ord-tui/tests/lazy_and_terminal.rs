//! Integration tests for non-TTY guards, Ctrl+C quit, lazy pane loading,
//! fatal error preservation, and 80x24 tab rendering.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::modal::{ActiveModal, ConfirmAction, ConfirmModal};
use ord_tui::model::UndoPlanData;
use ord_tui::ui;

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

fn render_at(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn non_tty_launch_exits_nonzero_with_clear_message() {
    let bin = env!("CARGO_BIN_EXE_ord-tui");
    let out = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn ord-tui");

    assert!(
        !out.status.success(),
        "expected non-zero exit when stdin/stdout are piped"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("interactive terminal") && stderr.contains("TTY"),
        "expected clear TTY error message on stderr, got: {stderr:?}"
    );
}

#[test]
fn ctrl_c_quits_from_main_screen_help_overlay_and_undo_modal() {
    let client = OrdClient::new(
        PathBuf::from("ord-nonexistent-for-ctrl-c-test"),
        PathBuf::from("."),
        "5s".to_owned(),
    );
    let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);

    // Main screen
    let mut app = App::new(client.clone(), None);
    assert!(!app.should_quit);
    app.handle_key(ctrl_c);
    assert!(app.should_quit, "Ctrl+C must quit from main screen");

    // Help overlay
    let mut app = App::new(client.clone(), None);
    app.show_help = true;
    app.handle_key(ctrl_c);
    assert!(
        app.should_quit,
        "Ctrl+C must quit when help overlay is open"
    );

    // Undo confirmation modal
    let mut app = App::new(client, None);
    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: " Confirm Selective Agent Run Undo ".to_owned(),
        header: "Dry-Run Preview: ord undo --run run-123".to_owned(),
        lines: vec![],
        confirm_prompt: "Press [y] to execute, or [n]/[Esc] to cancel.".to_owned(),
        scroll: 0,
        action: ConfirmAction::AgentUndo {
            run_id: "run-123".to_owned(),
            plan: UndoPlanData {
                schema: String::new(),
                mode: String::new(),
                dry_run: true,
                noop: false,
                op_id: None,
                run_id: Some("run-123".to_owned()),
                working_copy: None,
                plans: vec![],
            },
        },
    }));
    app.handle_key(ctrl_c);
    assert!(
        app.should_quit,
        "Ctrl+C must quit when undo confirmation modal is open"
    );
}

#[test]
fn non_repo_preserves_first_fatal_error_and_tracks_per_pane_error_counts() {
    let ord = ord_binary();
    let empty_dir =
        std::env::temp_dir().join(format!("ord-tui-fatal-preserve-{}", std::process::id()));
    let _ = fs::remove_dir_all(&empty_dir);
    fs::create_dir_all(&empty_dir).expect("create empty dir");

    let client = OrdClient::new(ord, empty_dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    let initial_banner = app.banner.clone().expect("initial error banner");
    assert!(initial_banner.is_error);
    assert!(
        initial_banner.message.contains("no_repository")
            || initial_banner.message.contains("not_a_repository"),
        "expected no_repository error, got: {}",
        initial_banner.message
    );
    assert!(
        initial_banner
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("ord init"),
        "expected ord init hint, got: {:?}",
        initial_banner.hint
    );
    assert_eq!(app.pane_error_count(Tab::Status), 1);
    assert_eq!(app.total_error_count(), 1);

    // Switching to another tab triggers another failure, but must NOT overwrite
    // the initial fatal error or its recovery hint.
    app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.active_tab, Tab::Log);
    assert_eq!(app.pane_error_count(Tab::Log), 1);
    assert_eq!(app.total_error_count(), 2);
    assert_eq!(app.banner.as_ref(), Some(&initial_banner));

    let screen = render_at(&app, 120, 32);
    assert!(screen.contains("no_repository") || screen.contains("not_a_repository"));
    assert!(screen.contains("+1 more"));
    assert!(screen.contains("ord init"));

    let _ = fs::remove_dir_all(&empty_dir);
}

#[cfg(unix)]
#[test]
fn startup_loads_only_status_then_lazily_fetches_and_caches_tabs_and_refreshes_active_only() {
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!("ord-tui-lazy-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let log_file = base.join("invocations.log");
    let stub = base.join("ord-stub.sh");
    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
for arg in "$@"; do
  case "$arg" in
    status)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"wc123456","working_copy_prefix":"wc12","changes":[],"conflicts":[],"warnings":[]}}}}'
      exit 0
      ;;
    log)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"log","ok":true,"data":{{"schema":"ordinality.cli.v1","mode":"log","revisions":[]}}}}'
      exit 0
      ;;
    diff)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"diff","ok":true,"data":{{"to":"@","files":[],"summary":{{"files":0,"insertions":0,"deletions":0}}}}}}'
      exit 0
      ;;
  esac
done
printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"unknown","ok":false,"error":{{"kind":"unknown","message":"unexpected"}}}}' >&2
exit 1
"#,
        log = log_file.display()
    );
    fs::write(&stub, script).expect("write stub script");
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).expect("chmod stub");

    let client = OrdClient::new(stub, base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    let read_lines = || -> Vec<String> {
        fs::read_to_string(&log_file)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    };

    // Startup invokes ONLY status (1 command).
    let calls = read_lines();
    assert_eq!(
        calls.len(),
        1,
        "expected 1 command at startup, got: {calls:?}"
    );
    assert!(calls[0].contains("status --no-snapshot"));
    assert!(app.loaded_tabs[Tab::Status.index()]);
    assert!(!app.loaded_tabs[Tab::Log.index()]);

    // Switching to Log loads it once.
    app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let calls = read_lines();
    assert_eq!(
        calls.len(),
        2,
        "expected Log to load on first visit: {calls:?}"
    );
    assert!(calls[1].contains("log --all"));
    assert!(app.loaded_tabs[Tab::Log.index()]);

    // Switching back to Status and then to Log again uses cache (no new invocations).
    app.handle_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE));
    app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
    let calls = read_lines();
    assert_eq!(
        calls.len(),
        2,
        "expected cached tabs not to re-fetch: {calls:?}"
    );

    // Pressing 'r' on Log refreshes ONLY Log (1 additional command).
    app.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let calls = read_lines();
    assert_eq!(
        calls.len(),
        3,
        "expected 'r' to refresh only active tab: {calls:?}"
    );
    assert!(calls[2].contains("log --all"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn narrow_80x24_and_120x32_tab_bars_render_all_tabs_including_7_and_8() {
    let client = OrdClient::new(
        PathBuf::from("ord-nonexistent-for-render"),
        PathBuf::from("/tmp/repo"),
        "5s".to_owned(),
    );
    let mut app = App::new(client, None);
    app.banner = None;

    // 120x32 shows full labels including 7:Agents and 8:Proof/Waves
    let wide = render_at(&app, 120, 32);
    assert!(wide.contains("1:Status"));
    assert!(wide.contains("7:Agents"));
    assert!(wide.contains("8:Proof/Waves"));

    // 80x24 shows compact labels with all 11 tabs visible including 9:PRs, 0:Ws, and -:Ops
    let narrow = render_at(&app, 80, 24);
    for label in [
        "1:Status", "2:Log", "3:Diff", "4:Blame", "5:Evo", "6:Conf", "7:Agents", "8:Proof",
        "9:PRs", "0:Ws", "-:Ops",
    ] {
        assert!(
            narrow.contains(label),
            "expected tab {label:?} to be visible at 80x24:\n{narrow}"
        );
    }
}

#[test]
fn tab_bar_adapts_cleanly_at_126_110_92_and_80_columns() {
    let client = OrdClient::new(
        PathBuf::from("ord-nonexistent-for-width-test"),
        PathBuf::from("/tmp/repo"),
        "5s".to_owned(),
    );
    let mut app = App::new_offline(client, None);
    app.banner = None;

    // 126 and 110 columns: full tab titles fit without clipping
    for width in [126u16, 110] {
        let wide = render_at(&app, width, 24);
        for label in [
            "1:Status",
            "2:Log",
            "3:Diff",
            "4:Blame",
            "5:Evolog",
            "6:Conflicts",
            "7:Agents",
            "8:Proof/Waves",
            "9:PRs",
            "0:Workspaces",
            "-:Oplog",
        ] {
            assert!(
                wide.contains(label),
                "expected full tab {label:?} at {width} columns:\n{wide}"
            );
        }
    }

    // 92 and 80 columns: compact titles fit all 11 tabs without clipping
    for width in [92u16, 80] {
        let screen = render_at(&app, width, 24);
        for label in [
            "1:Status", "2:Log", "3:Diff", "4:Blame", "5:Evo", "6:Conf", "7:Agents", "8:Proof",
            "9:PRs", "0:Ws", "-:Ops",
        ] {
            assert!(
                screen.contains(label),
                "expected compact tab {label:?} at {width} columns:\n{screen}"
            );
        }
    }
}
