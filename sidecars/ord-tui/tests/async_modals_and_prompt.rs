//! Tests for async modal workflows (non-blocking redraws, spinner updates, Esc cancellation,
//! write-mutation locking, Ctrl+C exit, error surfacing) and UTF-8 / multi-line TextPromptModal.

#[cfg(unix)]
use std::fs;
use std::path::PathBuf;
#[cfg(unix)]
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::{ClientError, OrdClient};
use ord_tui::modal::{ActiveModal, PromptAction, TextPromptModal};
use ord_tui::model::EnvelopeError;
use ord_tui::sanitize::is_unsafe_display_char;
use ord_tui::ui;
use ord_tui::worker::{WorkerPayload, WorkerResponse};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn shift(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::SHIFT)
}

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord-nonexistent-for-unit-test"),
        PathBuf::from("/tmp/ord-tui-async-modal-unit"),
        "5s".to_owned(),
    )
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
fn text_prompt_utf8_cursor_navigation_and_editing() {
    let mut app = App::new_offline(dummy_client(), None);
    app.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
        " Save Working Copy ",
        "Commit message:",
        "héllo 🚀 world",
        "Enter: Save | Esc: Cancel",
        PromptAction::Save,
        false,
    )));

    // Cursor starts at end (14 chars). Move left 6 chars -> before "world".
    for _ in 0..6 {
        app.handle_key(key(KeyCode::Left));
    }
    // Insert "rust " right before "world".
    for ch in "rust ".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(p.input, "héllo 🚀rust  world");
    } else {
        panic!("expected TextPrompt");
    }

    // Delete removes the extra space at cursor, Backspace removes ' ' before cursor.
    app.handle_key(key(KeyCode::Delete));
    app.handle_key(key(KeyCode::Home));
    app.handle_key(key(KeyCode::Right)); // past 'h'
    app.handle_key(key(KeyCode::Delete)); // deletes multi-byte 'é'
    app.handle_key(key(KeyCode::Char('e')));
    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(p.input, "hello 🚀rust world");
        assert_eq!(p.cursor, 2);
    } else {
        panic!("expected TextPrompt");
    }

    // Ctrl+E jumps to end, Ctrl+W deletes last word ("world").
    app.handle_key(ctrl('e'));
    app.handle_key(ctrl('w'));
    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(p.input, "hello 🚀rust ");
    } else {
        panic!("expected TextPrompt");
    }

    // Ctrl+A jumps to start, End jumps to end, Ctrl+U clears to line start.
    app.handle_key(ctrl('a'));
    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(p.cursor, 0);
    }
    app.handle_key(key(KeyCode::End));
    app.handle_key(ctrl('u'));
    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(p.input, "");
        assert_eq!(p.cursor, 0);
    }
}

#[test]
fn multiline_describe_prompt_edits_and_renders_without_x0a_while_sanitizing_controls() {
    let mut app = App::new_offline(dummy_client(), None);
    let initial = "Subject line\n\nBody line 1\nBody line 2";
    app.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
        " Describe Revision ",
        "New description for working copy (@):",
        initial,
        "Enter: Apply | Shift+Enter / Ctrl+J: Newline | Esc: Cancel",
        PromptAction::Describe { revision: None },
        true,
    )));

    // Render initial multi-line description: must NOT contain literal "\x0a".
    let screen = render_safe(&app);
    assert!(
        !screen.contains("\\x0a"),
        "multi-line prompt must not escape internal newlines as \\x0a:\n{screen}"
    );
    assert!(screen.contains("Subject line"));
    assert!(screen.contains("Body line 1"));
    assert!(screen.contains("Body line 2"));

    // Navigate up 1 line (to "Body line 1"), jump to end of line (Ctrl+E), insert newline via Shift+Enter,
    // type a new line, and insert another newline via Ctrl+J.
    app.handle_key(key(KeyCode::Up));
    app.handle_key(ctrl('e'));
    app.handle_key(shift(KeyCode::Enter));
    for ch in "Middle line".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(ctrl('j'));
    for ch in "Extra".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    // Ctrl+U clears only the current line ("Extra"), preserving earlier lines.
    app.handle_key(ctrl('u'));
    app.handle_key(key(KeyCode::Backspace)); // removes the '\n' before empty line

    if let Some(ActiveModal::TextPrompt(ref p)) = app.modal {
        assert_eq!(
            p.input,
            "Subject line\n\nBody line 1\nMiddle line\nBody line 2"
        );
    } else {
        panic!("expected TextPrompt");
    }

    // Unsafe control characters inside a multi-line description must still be escaped per line.
    if let Some(ActiveModal::TextPrompt(ref mut p)) = app.modal {
        p.input = "Clean line\nBad \x1b[31mred\u{202e}line".to_owned();
        p.cursor = p.input.chars().count();
    }
    let sanitized = render_safe(&app);
    assert!(
        !sanitized.contains("\\x0a"),
        "internal newline must remain a line break:\n{sanitized}"
    );
    assert!(sanitized.contains("Clean line"));
    assert!(sanitized.contains("\\x1b"));
    assert!(sanitized.contains("\\xe2\\x80\\xae"));
}

#[cfg(unix)]
#[test]
fn slow_modal_read_and_write_stay_responsive_with_spinner_esc_cancel_and_ctrl_c() {
    let base = std::env::temp_dir().join(format!("ord-tui-async-modal-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let branch_pid_file = base.join("branch.pid");
    let save_pid_file = base.join("save.pid");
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
      exec sleep 30
      ;;
    save)
      printf '%s\n' "$$" > "{save_pid}"
      exec sleep 30
      ;;
  esac
done
exit 1
"#,
        branch_pid = branch_pid_file.display(),
        save_pid = save_pid_file.display(),
    );
    write_executable(&stub, &script);

    let client = OrdClient::new(stub, base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // 1. Slow modal read ('c' -> `ord branch list`): returns immediately, shows LoadingModal with spinner.
    let start = Instant::now();
    app.handle_key(key(KeyCode::Char('c')));
    assert!(
        start.elapsed() < Duration::from_millis(50),
        "opening branch picker blocked UI thread"
    );
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));

    let branch_pid = wait_for_pid_file(&branch_pid_file, Duration::from_secs(5));
    assert!(is_process_alive(branch_pid));

    // Spinner advances across poll_worker() redraw ticks while subprocess runs.
    let frame_a = render_safe(&app);
    assert!(frame_a.contains("Loading Branches"));
    app.poll_worker();
    let frame_b = render_safe(&app);
    assert_ne!(
        frame_a, frame_b,
        "spinner frame should animate across ticks"
    );

    // Pressing Esc cancels the read preview and kills the subprocess.
    app.handle_key(key(KeyCode::Esc));
    assert!(app.modal.is_none());
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| b.message.contains("canceled")));
    let deadline = Instant::now() + Duration::from_millis(500);
    while is_process_alive(branch_pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !is_process_alive(branch_pid),
        "Esc should cancel and terminate branch list child {branch_pid}"
    );

    // 2. Slow write mutation ('s' -> submit `ord save`): returns immediately, Esc does NOT cancel,
    // and Ctrl+C exits within 100 ms and reaps the child process.
    app.handle_key(key(KeyCode::Char('s')));
    for ch in "slow commit".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    let submit_start = Instant::now();
    app.handle_key(key(KeyCode::Enter));
    assert!(
        submit_start.elapsed() < Duration::from_millis(50),
        "submitting save blocked UI thread"
    );
    assert!(app.has_active_write_mutation());
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));

    let save_pid = wait_for_pid_file(&save_pid_file, Duration::from_secs(5));
    assert!(is_process_alive(save_pid));

    // Pressing Esc while a write mutation is running must keep the write protected.
    app.handle_key(key(KeyCode::Esc));
    assert!(
        matches!(app.modal, Some(ActiveModal::Loading(_))),
        "Esc must not dismiss an active write mutation"
    );
    assert!(app.has_active_write_mutation());
    assert!(is_process_alive(save_pid));

    // Pressing Ctrl+C quits immediately (< 100 ms) and terminates + reaps the child.
    let quit_start = Instant::now();
    app.handle_key(ctrl('c'));
    drop(app);
    let quit_elapsed = quit_start.elapsed();
    assert!(
        quit_elapsed < Duration::from_millis(100),
        "Ctrl+C during slow write took {quit_elapsed:?}"
    );
    assert!(
        !is_process_alive(save_pid),
        "orphan save child {save_pid} still alive after Ctrl+C"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn concurrent_write_mutation_is_rejected_and_errors_surface_in_footer() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Status;

    // Submit first write mutation (Save).
    app.handle_key(key(KeyCode::Char('s')));
    for ch in "first write".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(app.has_active_write_mutation());
    let first_req_id = match &app.modal {
        Some(ActiveModal::Loading(m)) => m.request_id,
        other => panic!("expected Loading modal for first write, got {other:?}"),
    };

    // Even if another write prompt is submitted while the first write is in flight,
    // the write lock rejects it with an informational banner instead of spawning a second write.
    app.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
        " Create Branch ",
        "Branch:",
        "concurrent-branch",
        "Enter",
        PromptAction::BranchCreate { revision: None },
        false,
    )));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.has_active_write_mutation());
    let banner = app.banner.as_ref().expect("info banner expected");
    assert!(!banner.is_error);
    assert!(
        banner.message.contains("already in progress"),
        "unexpected banner: {:?}",
        banner.message
    );

    // Completing the first write with a structured ClientError clears the lock and surfaces
    // both the error message and recovery hint in the footer banner.
    app.apply_worker_response(WorkerResponse {
        id: first_req_id,
        payload: WorkerPayload::Save(Err(ClientError::Envelope {
            command: "save".to_owned(),
            error: EnvelopeError {
                kind: "lock_busy".to_owned(),
                message: "repository lock is held".to_owned(),
                hint: Some("retry after other ord command finishes".to_owned()),
            },
        })),
    });
    assert!(!app.has_active_write_mutation());
    assert!(app.modal.is_none());
    let err_banner = app.banner.as_ref().expect("error banner expected");
    assert!(err_banner.is_error);
    assert!(err_banner.message.contains("repository lock is held"));
    assert_eq!(
        err_banner.hint.as_deref(),
        Some("retry after other ord command finishes")
    );
}
