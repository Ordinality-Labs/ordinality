//! Tests for async modal worker offloading, spinner/loading overlays, Esc cancellation,
//! single in-flight write mutation locking, and UTF-8 multi-line TextPromptModal editing.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::modal::{ActiveModal, PromptAction, TextPromptModal};
use ord_tui::sanitize::is_unsafe_display_char;
use ord_tui::ui;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn shift(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::SHIFT)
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

#[cfg(unix)]
fn write_executable(path: &std::path::Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, content).expect("write stub script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod stub script");
}

#[cfg(unix)]
fn wait_for_pid_file(path: &std::path::Path, timeout: Duration) -> u32 {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(pid) = raw.trim().parse::<u32>()
        {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for pid file {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
fn is_process_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn text_prompt_utf8_cursor_navigation_editing_and_shortcuts() {
    let client = OrdClient::new(
        PathBuf::from("ord-nonexistent"),
        PathBuf::from("/tmp/repo"),
        "5s".to_owned(),
    );
    let mut app = App::new_offline(client, None);

    let initial = "héllo 世界".to_owned();
    let initial_len = initial.chars().count();
    app.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
        title: " Edit ".to_owned(),
        prompt: "Message:".to_owned(),
        input: initial,
        cursor: initial_len,
        multiline: false,
        hint: "Enter".to_owned(),
        action: PromptAction::Save,
    }));

    // Move left 3 chars (past "世界" and space) -> insert "🚀" -> "héllo🚀 世界"
    app.handle_key(key(KeyCode::Left));
    app.handle_key(key(KeyCode::Left));
    app.handle_key(key(KeyCode::Left));
    app.handle_key(key(KeyCode::Char('🚀')));
    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(p.input, "héllo🚀 世界");
        assert_eq!(p.cursor, 6);
    } else {
        panic!("expected TextPrompt");
    }

    // Delete removes the space at cursor -> "héllo🚀世界"
    app.handle_key(key(KeyCode::Delete));
    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(p.input, "héllo🚀世界");
    }

    // Home / Ctrl+A moves to start; Right moves past 'h'; Backspace removes 'h'
    app.handle_key(key(KeyCode::Home));
    app.handle_key(key(KeyCode::Right));
    app.handle_key(key(KeyCode::Backspace));
    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(p.input, "éllo🚀世界");
        assert_eq!(p.cursor, 0);
    }

    // Ctrl+E moves to end; insert " foo bar"; Ctrl+W deletes "bar"
    app.handle_key(ctrl('e'));
    for ch in " foo bar".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(ctrl('w'));
    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(p.input, "éllo🚀世界 foo ");
    }

    // Ctrl+U clears to line start
    app.handle_key(ctrl('u'));
    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(p.input, "");
        assert_eq!(p.cursor, 0);
    }
}

#[test]
fn multiline_describe_prompt_edits_and_renders_without_x0a_while_sanitizing_controls() {
    let client = OrdClient::new(
        PathBuf::from("ord-nonexistent"),
        PathBuf::from("/tmp/repo"),
        "5s".to_owned(),
    );
    let mut app = App::new_offline(client, None);

    let initial = "Subject line\nBody with \x1b[31mred\u{202e}".to_owned();
    let cursor = initial.chars().count();
    app.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
        title: " Describe Revision ".to_owned(),
        prompt: "New description:".to_owned(),
        input: initial,
        cursor,
        multiline: true,
        hint: "Enter: Apply | Shift+Enter/Ctrl+J: Newline".to_owned(),
        action: PromptAction::Describe { revision: None },
    }));

    // Render must split on '\n' without showing literal \x0a, while still escaping \x1b and bidi.
    let screen = render_safe(&app);
    assert!(
        !screen.contains("\\x0a"),
        "multi-line prompt must not escape internal newlines as \\x0a:\n{screen}"
    );
    assert!(screen.contains("Subject line"));
    assert!(screen.contains("Body with \\x1b[31mred\\xe2\\x80\\xae"));

    // Shift+Enter inserts a third line; Ctrl+J inserts a fourth line.
    app.handle_key(shift(KeyCode::Enter));
    for ch in "line3".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(ctrl('j'));
    for ch in "line4".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }

    // Move Up to line3, Home (start of line3), insert ">> "
    app.handle_key(key(KeyCode::Up));
    app.handle_key(ctrl('a'));
    for ch in ">> ".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    // Move Down back to line4, End, insert "!"
    app.handle_key(key(KeyCode::Down));
    app.handle_key(ctrl('e'));
    app.handle_key(key(KeyCode::Char('!')));

    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(
            p.input,
            "Subject line\nBody with \x1b[31mred\u{202e}\n>> line3\nline4!"
        );
    } else {
        panic!("expected TextPrompt");
    }

    let rendered = render_safe(&app);
    assert!(!rendered.contains("\\x0a"));
    assert!(rendered.contains(">> line3"));
    assert!(rendered.contains("line4!"));
}

#[cfg(unix)]
#[test]
fn slow_modal_preview_shows_spinner_allows_esc_cancel_and_ctrl_c_exit() {
    let base = std::env::temp_dir().join(format!("ord-tui-slow-modal-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let branch_pid_file = base.join("branch.pid");
    let undo_pid_file = base.join("undo.pid");
    let stub = base.join("ord-slow-modal.sh");

    let script = format!(
        r#"#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    status)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"wc1","working_copy_prefix":"wc1","changes":[],"conflicts":[],"warnings":[]}}}}'
      exit 0
      ;;
    branch)
      printf '%s\n' "$$" > "{branch_pid}"
      exec sleep 3
      ;;
    undo)
      printf '%s\n' "$$" > "{undo_pid}"
      exec sleep 3
      ;;
  esac
done
exit 1
"#,
        branch_pid = branch_pid_file.display(),
        undo_pid = undo_pid_file.display(),
    );
    write_executable(&stub, &script);

    let client = OrdClient::new(stub.clone(), base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // 1. Trigger branch switch picker ('c') — must return immediately with LoadingModal.
    let start = Instant::now();
    app.handle_key(key(KeyCode::Char('c')));
    assert!(
        start.elapsed() < Duration::from_millis(50),
        "opening branch picker blocked UI thread"
    );
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));

    let branch_pid = wait_for_pid_file(&branch_pid_file, Duration::from_secs(5));
    assert!(is_process_alive(branch_pid));

    // Redraw shows spinner and advances frames over time.
    let frame1 = render_safe(&app);
    assert!(frame1.contains("Running `ord branch list`..."));
    assert!(frame1.contains("Press Esc to cancel"));
    std::thread::sleep(Duration::from_millis(120));
    let frame2 = render_safe(&app);
    assert_ne!(
        frame1, frame2,
        "spinner frame should animate across redraws"
    );

    // Pressing Esc cancels the read immediately and kills the child.
    let cancel_start = Instant::now();
    app.handle_key(key(KeyCode::Esc));
    assert!(cancel_start.elapsed() < Duration::from_millis(50));
    assert!(app.modal.is_none());
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("canceled")));

    let deadline = Instant::now() + Duration::from_millis(500);
    while is_process_alive(branch_pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !is_process_alive(branch_pid),
        "cancelled branch list child {branch_pid} should be terminated"
    );

    // 2. Trigger slow dry-run preview ('u') and exit immediately via Ctrl+C.
    app.handle_key(key(KeyCode::Char('u')));
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    let undo_pid = wait_for_pid_file(&undo_pid_file, Duration::from_secs(5));
    assert!(is_process_alive(undo_pid));

    let quit_start = Instant::now();
    app.handle_key(ctrl('c'));
    drop(app);
    assert!(
        quit_start.elapsed() < Duration::from_millis(100),
        "Ctrl+C must exit immediately while preview runs"
    );
    assert!(
        !is_process_alive(undo_pid),
        "undo preview child {undo_pid} must be reaped on Ctrl+C"
    );

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn slow_write_mutation_ignores_esc_rejects_concurrent_write_and_surfaces_errors() {
    let base = std::env::temp_dir().join(format!("ord-tui-slow-write-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let save_pid_file = base.join("save.pid");
    let stub = base.join("ord-slow-write.sh");

    let script = format!(
        r#"#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    status)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"wc1","working_copy_prefix":"wc1","changes":[],"conflicts":[],"warnings":[]}}}}'
      exit 0
      ;;
    save)
      printf '%s\n' "$$" > "{save_pid}"
      exec sleep 3
      ;;
    branch)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"branch list","ok":false,"error":{{"kind":"lock_busy","message":"repository lock is busy","hint":"retry after other ord process finishes"}}}}'
      exit 1
      ;;
  esac
done
exit 1
"#,
        save_pid = save_pid_file.display(),
    );
    write_executable(&stub, &script);

    let client = OrdClient::new(stub, base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // 1. Failed modal read surfaces error + hint in footer banner.
    app.active_tab = Tab::Status;
    app.handle_key(key(KeyCode::Char('c')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app.modal.is_none());
    let banner = app.banner.as_ref().expect("error banner expected");
    assert!(banner.is_error);
    assert!(banner.message.contains("repository lock is busy"));
    assert_eq!(
        banner.hint.as_deref(),
        Some("retry after other ord process finishes")
    );

    // 2. Start a slow write mutation (`ord save`).
    app.handle_key(key(KeyCode::Char('s')));
    for ch in "slow save".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(app.is_write_mutation_in_flight());
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));

    let save_pid = wait_for_pid_file(&save_pid_file, Duration::from_secs(5));
    assert!(is_process_alive(save_pid));

    // Esc must NOT cancel an active write mutation.
    app.handle_key(key(KeyCode::Esc));
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));
    assert!(app.is_write_mutation_in_flight());
    assert!(is_process_alive(save_pid));

    // Even if modal were cleared, attempting a second write mutation is rejected with an info banner.
    let in_flight_before = app.in_flight_count();
    app.modal = None;
    app.handle_key(key(KeyCode::Char('s')));
    assert!(app.modal.is_none());
    assert_eq!(app.in_flight_count(), in_flight_before);
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("already in progress")));

    // Ctrl+C still exits immediately and reaps the write child.
    let quit_start = Instant::now();
    app.handle_key(ctrl('c'));
    drop(app);
    assert!(quit_start.elapsed() < Duration::from_millis(100));
    assert!(!is_process_alive(save_pid));

    let _ = fs::remove_dir_all(&base);
}
