//! Integration tests for the shared scrollable modal shell, bounded modal sizing,
//! scrollable help overlay, auto-scrolling multi-line text prompt, wrapped loading modal,
//! bounded error history + wrapped footer + interactive error inspector (`E`), and
//! panic hook terminal restore ordering.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Banner, Tab, MAX_ERROR_HISTORY};
use ord_tui::client::OrdClient;
use ord_tui::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, LoadingModal, PickerAction, PickerItem, PickerModal,
    PromptAction, TextPromptModal,
};
use ord_tui::sanitize::is_unsafe_display_char;
use ord_tui::terminal::{chain_panic_hook, install_panic_hook, restore_terminal_with};
use ord_tui::ui;
use ord_tui::worker::CancelSlot;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord-nonexistent-for-modal-shell-test"),
        PathBuf::from("/tmp/ord-tui-modal-shell-test"),
        "5s".to_owned(),
    )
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
fn help_modal_at_80x24_scrolls_to_bottom_and_back_without_clipping() {
    let mut app = App::new_offline(dummy_client(), None);
    app.handle_key(key(KeyCode::Char('?')));
    assert!(app.show_help);
    assert_eq!(app.help_scroll, 0);

    let top_screen = render_at(&app, 80, 24);
    assert!(
        top_screen.contains("Ordinality TUI Keybindings"),
        "expected pinned help header:\n{top_screen}"
    );
    assert!(
        top_screen.contains("1..9, 0, -"),
        "expected top binding visible at scroll 0:\n{top_screen}"
    );
    assert!(
        top_screen.contains("Scroll (1/"),
        "expected pinned scroll footer:\n{top_screen}"
    );
    assert!(
        !top_screen.contains("q / Ctrl+c"),
        "expected bottom binding to be below initial 80x24 viewport:\n{top_screen}"
    );

    // Step down with j, Down, PageDown, then jump to bottom with G.
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.help_scroll, 1);
    app.handle_key(key(KeyCode::Down));
    assert_eq!(app.help_scroll, 2);
    app.handle_key(key(KeyCode::PageDown));
    assert!(app.help_scroll >= 10);
    app.handle_key(key(KeyCode::Char('G')));

    let bottom_screen = render_at(&app, 80, 24);
    assert!(
        bottom_screen.contains("Ordinality TUI Keybindings"),
        "header must stay pinned when scrolled to bottom:\n{bottom_screen}"
    );
    assert!(
        bottom_screen.contains("q / Ctrl+c"),
        "bottom line (`q / Ctrl+c`) must be visible at 80x24 after scrolling:\n{bottom_screen}"
    );
    assert!(
        bottom_screen.contains("Open Error Inspector"),
        "error inspector binding should be documented in help:\n{bottom_screen}"
    );
    assert!(
        bottom_screen.contains("?/q/Esc: Close"),
        "footer hint must stay pinned at bottom:\n{bottom_screen}"
    );

    // Scroll back up with k, Up, PageUp, and g.
    let at_bottom = app.help_scroll;
    app.handle_key(key(KeyCode::Char('k')));
    assert!(app.help_scroll < at_bottom);
    app.handle_key(key(KeyCode::Up));
    app.handle_key(key(KeyCode::PageUp));
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.help_scroll, 0);
    let back_to_top = render_at(&app, 80, 24);
    assert!(back_to_top.contains("1..9, 0, -"));

    // Ctrl+c must quit immediately from help overlay.
    app.handle_key(ctrl('c'));
    assert!(app.should_quit);
}

#[test]
fn multiline_text_prompt_at_80x24_keeps_cursor_and_hint_visible_from_line_1_to_15() {
    let mut app = App::new_offline(dummy_client(), None);
    let lines: Vec<String> = (1..=15)
        .map(|i| format!("Line {i:02}: commit description body"))
        .collect();
    let hint = "Enter: Apply | Shift+Enter / Ctrl+J: Newline | Esc: Cancel";
    app.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
        " Describe Revision ",
        "New description for working copy (@):",
        lines.join("\n"),
        hint,
        PromptAction::Describe { revision: None },
        true,
    )));

    // Cursor starts at end of Line 15.
    let screen_bottom = render_at(&app, 80, 24);
    assert!(
        screen_bottom.contains("Line 15: commit description body_"),
        "expected cursor on Line 15 to be visible at 80x24:\n{screen_bottom}"
    );
    assert!(
        screen_bottom.contains("Enter: Apply"),
        "expected pinned footer hint at 80x24:\n{screen_bottom}"
    );
    assert!(
        screen_bottom.contains("New description for working copy (@):"),
        "expected pinned prompt header at 80x24:\n{screen_bottom}"
    );

    // Move cursor up line-by-line from Line 15 to Line 1; current line and hint stay visible.
    for expected_line in (1..=14).rev() {
        app.handle_key(key(KeyCode::Up));
        let screen = render_at(&app, 80, 24);
        let marker = format!("Line {expected_line:02}: commit description body");
        assert!(
            screen.contains(&marker),
            "expected cursor line {expected_line:02} visible while moving up:\n{screen}"
        );
        assert!(
            screen.contains("Enter: Apply"),
            "footer hint must remain pinned on line {expected_line:02}:\n{screen}"
        );
    }

    // Move cursor back down from Line 1 to Line 15; current line and hint stay visible.
    for expected_line in 2..=15 {
        app.handle_key(key(KeyCode::Down));
        let screen = render_at(&app, 80, 24);
        let marker = format!("Line {expected_line:02}: commit description body");
        assert!(
            screen.contains(&marker),
            "expected cursor line {expected_line:02} visible while moving down:\n{screen}"
        );
        assert!(
            screen.contains("Enter: Apply"),
            "footer hint must remain pinned on line {expected_line:02}:\n{screen}"
        );
    }

    // Ctrl+c quits immediately from TextPromptModal.
    app.handle_key(ctrl('c'));
    assert!(app.should_quit);
}

#[test]
fn loading_modal_long_message_at_80x24_wraps_and_pins_footer_hints() {
    let mut app = App::new_offline(dummy_client(), None);
    let long_msg = "Fetching repository metadata and dry-run preview over a very long path \
        /workspace/services/ordinality/sidecars/ord-tui/src/ui_modals.rs with extra diagnostic \
        context so the message wraps across several lines inside the modal body without clipping \
        the pinned footer row \x1b[31mUNSAFE\u{202e}END";

    // Cancellable loading modal keeps `Esc: Cancel` pinned.
    app.modal = Some(ActiveModal::Loading(LoadingModal {
        title: " Loading Preview ".to_owned(),
        message: long_msg.to_owned(),
        request_id: 1,
        cancel_slot: Some(CancelSlot::ModalRead),
    }));
    let cancel_screen = render_at(&app, 80, 24);
    assert!(
        cancel_screen.contains("Esc: Cancel"),
        "expected `Esc: Cancel` pinned in loading modal footer at 80x24:\n{cancel_screen}"
    );
    assert!(
        cancel_screen.contains("Fetching repository metadata"),
        "expected wrapped loading message in body:\n{cancel_screen}"
    );

    // Write-locked loading modal keeps the write-lock hint pinned.
    app.modal = Some(ActiveModal::Loading(LoadingModal {
        title: " Saving Working Copy ".to_owned(),
        message: long_msg.to_owned(),
        request_id: 2,
        cancel_slot: None,
    }));
    let write_screen = render_at(&app, 80, 24);
    assert!(
        write_screen.contains("Write in progress (cannot cancel with Esc)"),
        "expected write-lock hint pinned in loading modal footer at 80x24:\n{write_screen}"
    );
}

#[test]
fn error_footer_wraps_with_capped_height_and_error_inspector_shows_bounded_history() {
    let mut app = App::new_offline(dummy_client(), None);

    let err1_msg = "FIRST_LONG_ERROR: failed to synchronize working copy snapshot across \
        multiple nested subdirectories in repository alpha-bravo-charlie-delta-echo-foxtrot";
    let err1_hint = "Run `ord doctor --verify` and inspect `.ord/lock` before retrying.";
    let err2_msg = "SECOND_LONG_ERROR: remote forge request timed out after waiting for \
        upstream endpoint https://example.invalid/api/v1/pull-requests with \x1b[31mANSI\u{202e}";
    let err2_hint = "Retry with `r` or check network connectivity.";

    app.record_error(Tab::Status, err1_msg, Some(err1_hint.to_owned()));
    app.pane_error_counts[Tab::Status.index()] = 1;
    app.record_error(Tab::PullRequests, err2_msg, Some(err2_hint.to_owned()));
    app.pane_error_counts[Tab::PullRequests.index()] = 1;
    app.banner = Some(Banner {
        is_error: true,
        message: err2_msg.to_owned(),
        hint: Some(err2_hint.to_owned()),
    });

    // At 80x24, footer wraps error text, displays `+1 more` and `E: Errors`, and keeps
    // the main pane >= 8 rows tall (inner viewport_height >= 6).
    let footer_screen = render_at(&app, 80, 24);
    assert!(
        footer_screen.contains("E: Errors"),
        "expected `E: Errors` cue in error footer:\n{footer_screen}"
    );
    assert!(
        footer_screen.contains("+1 more"),
        "expected `+1 more` badge in error footer:\n{footer_screen}"
    );
    assert!(
        footer_screen.contains("SECOND_LONG_ERROR") && footer_screen.contains("https://example"),
        "expected wrapped error banner text beyond column 71:\n{footer_screen}"
    );
    assert!(
        app.viewport_height.get() >= 6,
        "main pane inner height must stay >= 6 (outer >= 8) on 24-row terminal, got {}",
        app.viewport_height.get()
    );

    // Pressing `E` opens the scrollable error inspector showing all recorded errors and hints.
    app.handle_key(key(KeyCode::Char('E')));
    assert!(app.show_error_inspector);
    let inspector_screen = render_at(&app, 80, 24);
    assert!(
        inspector_screen.contains("Error Inspector"),
        "expected Error Inspector modal title:\n{inspector_screen}"
    );
    assert!(
        inspector_screen.contains("SECOND_LONG_ERROR")
            && inspector_screen.contains("Retry with `r`")
            && inspector_screen.contains("\\x1b"),
        "expected newest error, hint, and sanitized controls in inspector:\n{inspector_screen}"
    );
    assert!(
        inspector_screen.contains("FIRST_LONG_ERROR")
            && inspector_screen.contains("ord doctor --verify"),
        "expected earlier queued error and hint in inspector:\n{inspector_screen}"
    );
    assert!(
        inspector_screen.contains("E/q/Esc: Close"),
        "expected pinned close hint in error inspector:\n{inspector_screen}"
    );

    // Close inspector with Esc, verify bounded history cap at MAX_ERROR_HISTORY (100).
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.show_error_inspector);

    for i in 0..(MAX_ERROR_HISTORY + 25) {
        app.record_error(
            Tab::Log,
            format!("overflow-error-{i:03}: detailed diagnostic payload"),
            Some(format!("hint-{i:03}")),
        );
    }
    assert_eq!(app.error_history.len(), MAX_ERROR_HISTORY);
    assert!(app
        .error_history
        .back()
        .is_some_and(|e| e.message.contains("overflow-error-124")));
    assert!(app
        .error_history
        .front()
        .is_some_and(|e| e.message.contains("overflow-error-025")));

    // Scroll to the bottom of the 100-entry error inspector at 80x24.
    app.handle_key(key(KeyCode::Char('E')));
    let _ = render_at(&app, 80, 24);
    app.handle_key(key(KeyCode::Char('G')));
    let scrolled_inspector = render_at(&app, 80, 24);
    assert!(
        scrolled_inspector.contains("overflow-error-025")
            && scrolled_inspector.contains("hint-025"),
        "scrolling to bottom of error inspector must reach oldest retained error:\n{scrolled_inspector}"
    );

    // Ctrl+c quits immediately from error inspector.
    app.handle_key(ctrl('c'));
    assert!(app.should_quit);
}

#[test]
fn panic_hook_restores_terminal_before_chaining_and_is_idempotent() {
    // Calling install_panic_hook multiple times is safe and idempotent.
    install_panic_hook();
    install_panic_hook();

    // When no terminal session is active, restore_terminal_with is a clean no-op.
    let called = Arc::new(Mutex::new(0usize));
    let called_clone = Arc::clone(&called);
    assert!(!restore_terminal_with(move || {
        *called_clone.lock().expect("lock") += 1;
    }));
    assert_eq!(*called.lock().expect("lock"), 0);

    // Verify chain_panic_hook runs restore BEFORE chaining to the previous panic hook.
    let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let events_restore = Arc::clone(&events);
    let events_prev = Arc::clone(&events);

    let previous = std::panic::take_hook();
    std::panic::set_hook(chain_panic_hook(
        move || {
            events_restore.lock().expect("lock").push("restore");
        },
        move |info| {
            let msg = info.payload().downcast_ref::<&str>().copied().unwrap_or("");
            if msg == "ord-tui panic hook ordering test" {
                events_prev.lock().expect("lock").push("previous");
            }
        },
    ));

    let result = std::panic::catch_unwind(|| {
        panic!("ord-tui panic hook ordering test");
    });
    std::panic::set_hook(previous);

    assert!(result.is_err(), "expected panic to be caught");
    assert_eq!(
        *events.lock().expect("lock"),
        vec!["restore", "previous"],
        "terminal restore must execute before chaining to the previous panic hook"
    );
}

#[test]
fn bounded_modal_shell_renders_cleanly_on_tiny_terminals() {
    let mut app = App::new_offline(dummy_client(), None);

    // Help overlay on tiny 24x8 terminal
    app.show_help = true;
    let _ = render_at(&app, 24, 8);
    app.show_help = false;

    // Error inspector on tiny 24x8 terminal
    app.record_error(Tab::Status, "tiny terminal error", Some("hint".to_owned()));
    app.show_error_inspector = true;
    let _ = render_at(&app, 24, 8);
    app.show_error_inspector = false;

    // Picker modal on tiny 24x8 terminal
    app.modal = Some(ActiveModal::Picker(PickerModal {
        title: " Pick ".to_owned(),
        subtitle: "Choose".to_owned(),
        items: vec![PickerItem {
            label: "main".to_owned(),
            detail: "current".to_owned(),
            value: "main".to_owned(),
        }],
        selected: 0,
        action: PickerAction::SwitchBranch,
    }));
    let _ = render_at(&app, 24, 8);

    // Confirm modal on tiny 24x8 terminal
    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: " Confirm ".to_owned(),
        header: "Header".to_owned(),
        lines: vec!["line 1".to_owned(), "line 2".to_owned()],
        confirm_prompt: "y/n".to_owned(),
        scroll: 0,
        action: ConfirmAction::Undo,
    }));
    let _ = render_at(&app, 24, 8);
}
