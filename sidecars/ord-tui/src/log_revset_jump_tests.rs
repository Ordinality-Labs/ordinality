//! Unit tests for `Tab::Log` revset preset picker, bounded session history,
//! `Esc` reset precedence, quick jumps (`@`, `!`, `b`), and `sanitize_display` safety.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use crate::app::{App, Tab};
use crate::client::OrdClient;
use crate::command_palette::{CommandPaletteModal, PaletteTarget};
use crate::graph::render_graph_prefixes;
use crate::keymap::{Action, Keymap};
use crate::modal::{ActiveModal, PickerAction, PromptAction};
use crate::model::{LogData, LogRevision};
use crate::sanitize::is_unsafe_display_char;
use crate::ui;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn offline_log_app(revisions: Vec<LogRevision>) -> App {
    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    let mut app = App::new_offline(client, None);
    app.active_tab = Tab::Log;
    app.log_graph_prefixes = render_graph_prefixes(&revisions);
    app.log = LogData {
        schema: String::new(),
        mode: String::new(),
        revisions,
    };
    app
}

fn sample_rev(id: &str) -> LogRevision {
    LogRevision {
        change_id: format!("chg_{id}1234"),
        revision: format!("rev_{id}5678"),
        parents: Vec::new(),
        effective_parents: Vec::new(),
        time: 0,
        timestamp: String::new(),
        signer: "alice".to_owned(),
        agent_run: None,
        tag: None,
        description: format!("commit {id}"),
        working_copy: false,
        has_conflict: false,
        branches: Vec::new(),
        remotes: Vec::new(),
        tags: Vec::new(),
    }
}

#[test]
fn revset_picker_lists_builtin_presets_optional_reset_history_and_custom() {
    let mut app = offline_log_app(vec![sample_rev("a")]);
    app.record_log_revset_history("author(alice)");
    app.record_log_revset_history("mine()"); // duplicates built-in preset

    app.handle_key(key(KeyCode::Char('/')));
    let picker = match &app.modal {
        Some(ActiveModal::Picker(p)) if p.action == PickerAction::SelectLogRevset => p.clone(),
        other => panic!("expected SelectLogRevset picker, got: {other:?}"),
    };

    let labels: Vec<&str> = picker.items.iter().map(|i| i.label.as_str()).collect();
    assert!(!labels.contains(&"Reset to --all"));
    for preset in [
        "mine()",
        "mutable()",
        "conflicts()",
        "trunk()..@",
        "mutable() & ancestors(@)",
        "heads(all())",
        "immutable()",
    ] {
        assert!(labels.contains(&preset), "missing preset {preset}");
    }
    assert_eq!(
        labels.iter().filter(|&&l| l == "mine()").count(),
        1,
        "built-in preset should not be duplicated from history"
    );
    assert!(labels.contains(&"author(alice)"));
    assert_eq!(labels.last(), Some(&"Custom revset expression..."));

    // Selecting "Custom revset expression..." opens TextPromptModal(PromptAction::LogRevset).
    app.handle_key(key(KeyCode::Char('G')));
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::TextPrompt(ref p)) if p.action == PromptAction::LogRevset
    ));

    // When a revset is active, "Reset to --all" appears first.
    app.modal = None;
    app.log_revset = Some("mine()".to_owned());
    app.handle_key(key(KeyCode::Char('/')));
    let active_picker = match &app.modal {
        Some(ActiveModal::Picker(p)) if p.action == PickerAction::SelectLogRevset => p,
        other => panic!("expected SelectLogRevset picker, got: {other:?}"),
    };
    assert_eq!(active_picker.items[0].label, "Reset to --all");
    let mine_item = active_picker
        .items
        .iter()
        .find(|i| i.label == "mine()")
        .expect("mine() preset present");
    assert!(mine_item.detail.contains("(active)"));
}

#[test]
fn revset_history_deduplicates_moves_recent_to_front_and_caps_at_20() {
    let mut app = offline_log_app(vec![sample_rev("a")]);
    app.record_log_revset_history("   ");
    assert!(app.log_revset_history.is_empty());

    for idx in 0..25 {
        app.record_log_revset_history(&format!("description(item-{idx})"));
    }
    assert_eq!(app.log_revset_history.len(), 20);
    assert_eq!(
        app.log_revset_history.front().unwrap(),
        "description(item-24)"
    );
    assert_eq!(
        app.log_revset_history.back().unwrap(),
        "description(item-5)"
    );

    // Re-applying an existing entry moves it to front without duplicating.
    app.record_log_revset_history("description(item-10)");
    assert_eq!(app.log_revset_history.len(), 20);
    assert_eq!(
        app.log_revset_history.front().unwrap(),
        "description(item-10)"
    );
    assert_eq!(
        app.log_revset_history
            .iter()
            .filter(|e| e.as_str() == "description(item-10)")
            .count(),
        1
    );
}

#[test]
fn esc_cancel_or_clear_respects_precedence_before_resetting_log_revset() {
    let mut app = offline_log_app(vec![sample_rev("alpha")]);
    app.log_revset = Some("mine()".to_owned());
    app.tab_filters[Tab::Log.index()] = "alpha".to_owned();
    app.pane_searches[Tab::Log.index()].query = "commit".to_owned();

    // 1. First Esc clears pane search; filter and log_revset remain.
    app.handle_key(key(KeyCode::Esc));
    assert!(app.pane_searches[Tab::Log.index()].query.is_empty());
    assert_eq!(app.tab_filters[Tab::Log.index()], "alpha");
    assert_eq!(app.log_revset.as_deref(), Some("mine()"));
    assert!(app.modal.is_none());

    // 2. Second Esc clears tab_filters; log_revset remains.
    app.handle_key(key(KeyCode::Esc));
    assert!(app.tab_filters[Tab::Log.index()].is_empty());
    assert_eq!(app.log_revset.as_deref(), Some("mine()"));
    assert!(app.modal.is_none());

    // 3. Third Esc dispatches RequestKind::LogRevsetFilter { revset: None, limit: 100 }.
    app.handle_key(key(KeyCode::Esc));
    match &app.modal {
        Some(ActiveModal::Loading(loading)) => {
            assert_eq!(loading.title, " Filtering Log ");
            assert!(loading.message.contains("ord log --all"));
        }
        other => panic!("expected loading modal for --all reset, got: {other:?}"),
    }
}

#[test]
fn log_jump_working_copy_selects_wc_or_shows_banner() {
    let mut r0 = sample_rev("0");
    let mut r1 = sample_rev("1");
    let mut r2 = sample_rev("2");
    r0.description = "first".to_owned();
    r1.description = "second".to_owned();
    r2.description = "third".to_owned();
    r2.working_copy = true;

    let mut app = offline_log_app(vec![r0, r1, r2]);
    assert_eq!(app.log_selected, 0);

    app.handle_key(key(KeyCode::Char('@')));
    assert_eq!(app.log_selected, 2);
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains('@')));

    // Filter out working copy -> `@` shows informative banner without panicking.
    app.tab_filters[Tab::Log.index()] = "first".to_owned();
    app.log_selected = 0;
    app.handle_key(key(KeyCode::Char('@')));
    assert_eq!(app.log_selected, 0);
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("not visible")));
}

#[test]
fn log_jump_conflict_cycles_with_wrap_around_or_shows_banner() {
    let r0 = sample_rev("0");
    let mut r1 = sample_rev("1");
    r1.has_conflict = true;
    let r2 = sample_rev("2");
    let mut r3 = sample_rev("3");
    r3.has_conflict = true;

    let mut app = offline_log_app(vec![r0, r1, r2, r3]);
    assert_eq!(app.log_selected, 0);

    app.handle_key(key(KeyCode::Char('!')));
    assert_eq!(app.log_selected, 1);
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| b.message.contains("1/2")));

    app.handle_key(key(KeyCode::Char('!')));
    assert_eq!(app.log_selected, 3);
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| b.message.contains("2/2")));

    // Wraps around back to first conflict.
    app.handle_key(key(KeyCode::Char('!')));
    assert_eq!(app.log_selected, 1);

    // No conflicts -> informative banner.
    let mut clean_app = offline_log_app(vec![sample_rev("clean")]);
    clean_app.handle_key(key(KeyCode::Char('!')));
    assert_eq!(clean_app.log_selected, 0);
    assert!(clean_app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("no conflicted revisions")));
}

#[test]
fn log_jump_ref_opens_picker_jumps_to_branch_or_tag_and_sanitizes() {
    let r0 = sample_rev("0");
    let mut r1 = sample_rev("1");
    r1.branches = vec!["feat/\x1b[31m\nunsafe".to_owned()];
    let mut r2 = sample_rev("2");
    r2.tags = vec!["v1.0\u{202e}rc".to_owned()];

    let mut app = offline_log_app(vec![r0, r1, r2]);
    app.handle_key(key(KeyCode::Char('b')));

    let picker = match &app.modal {
        Some(ActiveModal::Picker(p)) if p.action == PickerAction::LogJumpRef => p.clone(),
        other => panic!("expected LogJumpRef picker, got: {other:?}"),
    };
    assert_eq!(picker.items.len(), 2);
    for item in &picker.items {
        assert!(!item.label.chars().any(is_unsafe_display_char));
        assert!(!item.detail.chars().any(is_unsafe_display_char));
    }
    assert!(picker.items[0].label.starts_with("[branch] "));
    assert!(picker.items[1].label.starts_with("[tag] "));

    // Move to the tag entry and press Enter -> jumps to index 2.
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.modal.is_none());
    assert_eq!(app.log_selected, 2);
    let banner = app.banner.as_ref().expect("expected jump banner");
    assert!(!banner.message.chars().any(is_unsafe_display_char));

    // When no branches or tags exist, pressing `b` shows an info banner.
    let mut empty_refs = offline_log_app(vec![sample_rev("plain")]);
    empty_refs.handle_key(key(KeyCode::Char('b')));
    assert!(empty_refs.modal.is_none());
    assert!(empty_refs
        .banner
        .as_ref()
        .is_some_and(|b| b.message.contains("no branches or tags")));
}

#[test]
fn render_log_title_shows_esc_reset_and_sanitizes_active_revset() {
    let mut app = offline_log_app(vec![sample_rev("a")]);
    app.log_revset = Some("mine()\x1b[31m\n".to_owned());

    let backend = TestBackend::new(140, 14);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, &app))
        .expect("draw log tab");

    let buf = terminal.backend().buffer();
    let mut rendered = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            rendered.push_str(buf[(x, y)].symbol());
        }
        rendered.push('\n');
    }

    assert!(rendered.contains("Esc: Reset"), "rendered:\n{rendered}");
    assert!(
        rendered.contains("[revset: mine()\\x1b[31m\\x0a]"),
        "rendered:\n{rendered}"
    );
    assert!(!rendered.contains('\x1b'));
}

#[test]
fn new_log_jump_actions_are_in_help_palette_and_rebindable() {
    let mut km = Keymap::default();

    // Priority: `b` is LogJumpRef on Tab::Log and OpenBlame on Tab::Status.
    assert_eq!(
        km.resolve(key(KeyCode::Char('b')), Tab::Log),
        Some(Action::LogJumpRef)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('b')), Tab::Status),
        Some(Action::OpenBlame)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('@')), Tab::Log),
        Some(Action::LogJumpWorkingCopy)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('!')), Tab::Log),
        Some(Action::LogJumpConflict)
    );

    // Help overlay mentions quick jumps.
    let help = km.help_entries().join("\n");
    assert!(help.contains("@/!/b: Log @/!/ref"), "help:\n{help}");

    // Command palette exposes all three actions as active on Tab::Log.
    let palette = CommandPaletteModal::new(&km, &[], Tab::Log);
    for action in [
        Action::LogJumpWorkingCopy,
        Action::LogJumpConflict,
        Action::LogJumpRef,
    ] {
        let entry = palette
            .all_entries
            .iter()
            .find(|e| e.target == PaletteTarget::Builtin(action))
            .unwrap_or_else(|| panic!("missing palette entry for {action:?}"));
        assert!(entry.active_on_tab);
    }

    // Rebinding via `[keys]` action names works and still rejects Ctrl+c.
    assert_eq!(
        Action::from_name("log_jump_working_copy"),
        Some(Action::LogJumpWorkingCopy)
    );
    assert_eq!(
        Action::from_name("log_jump_conflict"),
        Some(Action::LogJumpConflict)
    );
    assert_eq!(Action::from_name("log_jump_ref"), Some(Action::LogJumpRef));
    km.set_action_bindings(Action::LogJumpWorkingCopy, &["w".to_owned()])
        .expect("rebind log_jump_working_copy");
    assert_eq!(
        km.resolve(key(KeyCode::Char('w')), Tab::Log),
        Some(Action::LogJumpWorkingCopy)
    );
    assert!(km
        .set_action_bindings(Action::LogJumpConflict, &["Ctrl+c".to_owned()])
        .is_err());
}
