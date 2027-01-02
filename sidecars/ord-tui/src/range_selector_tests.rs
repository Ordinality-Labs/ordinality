//! Unit tests for `Tab::Log` and `Tab::Oplog` range selectors and `OpRestore` diff drill-down.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use crate::app::{App, PaneFocus, Tab};
use crate::app_commands::LogTargetOp;
use crate::client::OrdClient;
use crate::config::parse_config_str;
use crate::keymap::{Action, Keymap};
use crate::modal::{ActiveModal, ConfirmAction, ConfirmModal, PromptAction};
use crate::model::{
    DiffData, DiffFile, DiffSummary, EvologData, EvologEntry, LogData, LogRevision, OpEntry,
    OpLogData,
};
use crate::model_diff::DiffTarget;
use crate::ui::draw;

fn offline_app() -> App {
    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    App::new_offline(client, None)
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn type_str(app: &mut App, s: &str) {
    for c in s.chars() {
        app.handle_key(key(KeyCode::Char(c)));
    }
}

fn render_text(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal
        .draw(|frame| draw(frame, app))
        .expect("render frame");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn banner_msg(app: &App) -> &str {
    app.banner.as_ref().map_or("", |b| b.message.as_str())
}

fn make_rev(revision: &str, change_id: &str, description: &str, working_copy: bool) -> LogRevision {
    LogRevision {
        change_id: change_id.to_owned(),
        revision: revision.to_owned(),
        parents: Vec::new(),
        effective_parents: Vec::new(),
        time: 0,
        timestamp: "2026-01-01T00:00:00Z".to_owned(),
        signer: "alice".to_owned(),
        agent_run: None,
        tag: None,
        description: description.to_owned(),
        working_copy,
        has_conflict: false,
        branches: Vec::new(),
        remotes: Vec::new(),
        tags: Vec::new(),
    }
}

fn sample_diff_data() -> DiffData {
    DiffData {
        from: Some("rev0".to_owned()),
        to: "rev1".to_owned(),
        to_tree: Some("tree1".to_owned()),
        files: vec![DiffFile {
            path: "src/lib.rs".to_owned(),
            change: "modified".to_owned(),
            binary: false,
            insertions: Some(1),
            deletions: Some(1),
            old_path: None,
            patch: Some(
                "diff --ord a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n"
                    .to_owned(),
            ),
        }],
        summary: DiffSummary {
            files: 1,
            insertions: 1,
            deletions: 1,
        },
    }
}

fn sample_log_revisions() -> Vec<LogRevision> {
    vec![
        make_rev("rev_cccc333344445555", "chg_cccc", "commit three", true),
        make_rev("rev_bbbb222233334444", "chg_bbbb", "commit two", false),
        make_rev("rev_aaaa111122223333", "chg_aaaa", "commit one", false),
    ]
}

fn sample_oplog_entries() -> Vec<OpEntry> {
    vec![
        OpEntry {
            op_id: "op_3333cccc4444dddd".to_owned(),
            op_type: "save".to_owned(),
            ..OpEntry::default()
        },
        OpEntry {
            op_id: "op_2222bbbb3333cccc".to_owned(),
            op_type: "describe".to_owned(),
            ..OpEntry::default()
        },
        OpEntry {
            op_id: "op_1111aaaa2222bbbb".to_owned(),
            op_type: "init".to_owned(),
            ..OpEntry::default()
        },
    ]
}

#[test]
fn revision_range_default_label_uses_range_while_evolog_keeps_evolog_prefix() {
    let target = DiffTarget::RevisionRange {
        from: "rev_aaaa111122223333".to_owned(),
        to: "rev_bbbb222233334444".to_owned(),
    };
    assert_eq!(target.default_label(), "range rev_aaaa1111..rev_bbbb2222");

    let mut app = offline_app();
    app.evolog = EvologData {
        revision: "rev_head".to_owned(),
        entries: vec![EvologEntry {
            change_id: "chg_1".to_owned(),
            revision: "rev_new_1234567890".to_owned(),
            timestamp: "2026-01-01T00:00:00Z".to_owned(),
            signer: "alice".to_owned(),
            op_id: None,
            op_type: Some("describe".to_owned()),
            tags: Vec::new(),
            description: "new".to_owned(),
            predecessors: vec!["rev_old_1234567890".to_owned()],
            is_working_copy: true,
        }],
    };
    app.active_tab = Tab::Evolog;
    app.evolog_selected = 0;
    app.handle_key(key(KeyCode::Char('d')));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(app.diff_target_label, "evolog rev_old_1234..rev_new_1234");
}

#[test]
fn log_visual_compare_renders_badges_blocks_self_compare_and_opens_range_diff() {
    let mut app = offline_app();
    app.log = LogData {
        revisions: sample_log_revisions(),
        ..LogData::default()
    };
    app.active_tab = Tab::Log;
    app.log_selected = 2; // commit one (from)

    // Normal mode pane title advertises m: Compare
    let normal_screen = render_text(&app, 140, 28);
    assert!(
        normal_screen.contains("m: Compare"),
        "expected m: Compare in Log pane title:\n{normal_screen}"
    );

    // Enter visual compare mode via 'm'
    app.handle_key(key(KeyCode::Char('m')));
    let sel = app
        .log_target_select
        .as_ref()
        .expect("log_target_select should be active");
    assert_eq!(sel.op, LogTargetOp::Compare);
    assert_eq!(sel.source_index, 2);
    assert_eq!(sel.source_revision, "rev_aaaa111122223333");

    // Verify self-comparison is blocked
    let mut sel_same = app.log_target_select.take().unwrap();
    sel_same.target_index = 2;
    app.log_target_select = Some(sel_same);
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Log);
    assert!(
        banner_msg(&app).contains("destination revision cannot be the same as source revision"),
        "unexpected banner: {:?}",
        app.banner
    );

    // Move target to commit three (index 0) via 'g'
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.log_target_select.as_ref().unwrap().target_index, 0);
    let selecting_screen = render_text(&app, 140, 28);
    assert!(
        selecting_screen.contains("[SRC]") && selecting_screen.contains("[DST->]"),
        "expected [SRC] and [DST->] badges:\n{selecting_screen}"
    );
    assert!(
        selecting_screen.contains("Enter: Diff"),
        "expected Enter: Diff in Compare selection title:\n{selecting_screen}"
    );

    // Confirm with Enter -> opens read-only RevisionRange diff
    app.handle_key(key(KeyCode::Enter));
    assert!(app.log_target_select.is_none());
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(app.diff_return_tab, Some(Tab::Log));
    assert_eq!(
        app.diff_target,
        DiffTarget::RevisionRange {
            from: "rev_aaaa111122223333".to_owned(),
            to: "rev_cccc333344445555".to_owned(),
        }
    );
    assert!(app.diff_target.is_read_only());
    assert_eq!(app.diff_target_label, "range rev_aaaa1111..rev_cccc3333");

    // Read-only hunk staging guards must block Space / x / L / S
    app.diff = sample_diff_data();
    app.diff_selected = 0;
    for ch in [' ', 'x', 'L', 'S'] {
        app.banner = None;
        app.handle_key(key(KeyCode::Char(ch)));
        assert!(
            banner_msg(&app).contains("read-only"),
            "expected read-only guard on '{ch}', got {:?}",
            app.banner
        );
    }

    // Esc returns to Tab::Log with original source selection preserved
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Log);
    assert_eq!(app.log_selected, 2);
}

#[test]
fn log_compare_manual_revset_fallback_validates_and_dispatches_range() {
    let mut app = offline_app();
    app.log = LogData {
        revisions: sample_log_revisions(),
        ..LogData::default()
    };
    app.active_tab = Tab::Log;
    app.log_selected = 1; // rev_bbbb222233334444

    // Press 'm' to enter visual selection, then 'm' again for manual revset prompt
    app.handle_key(key(KeyCode::Char('m')));
    app.handle_key(key(KeyCode::Char('m')));
    assert!(app.log_target_select.is_none());
    let Some(ActiveModal::TextPrompt(ref p)) = app.modal else {
        panic!("expected TextPrompt modal");
    };
    assert_eq!(
        p.action,
        PromptAction::CompareDest {
            from: "rev_bbbb222233334444".to_owned(),
        }
    );

    // Self-compare via manual prompt is rejected
    type_str(&mut app, "rev_bbbb222233334444");
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Log);
    assert!(
        banner_msg(&app).contains("destination revision cannot be the same as source revision"),
        "unexpected banner: {:?}",
        app.banner
    );

    // Valid revset opens read-only RevisionRange diff
    app.handle_key(key(KeyCode::Char('m')));
    app.handle_key(key(KeyCode::Char('m')));
    type_str(&mut app, "@-");
    app.handle_key(key(KeyCode::Enter));
    assert!(app.modal.is_none());
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(
        app.diff_target,
        DiffTarget::RevisionRange {
            from: "rev_bbbb222233334444".to_owned(),
            to: "@-".to_owned(),
        }
    );
    assert_eq!(app.diff_target_label, "range rev_bbbb2222..@-");
}

#[test]
fn oplog_direct_diff_to_current_and_visual_two_op_compare_preserve_selection() {
    let mut app = offline_app();
    app.oplog = OpLogData {
        operations: sample_oplog_entries(),
    };
    app.active_tab = Tab::Oplog;
    app.oplog_selected = 1; // op_2222bbbb3333cccc

    // Pane title advertises D: Diff @ and m: Compare
    let oplog_screen = render_text(&app, 140, 28);
    assert!(
        oplog_screen.contains("D: Diff @") && oplog_screen.contains("m: Compare"),
        "expected D: Diff @ and m: Compare in Oplog pane title:\n{oplog_screen}"
    );

    // 1. Direct 'D' opens DiffTarget::OpDiff { from, to: None } against @
    app.handle_key(key(KeyCode::Char('D')));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(app.diff_return_tab, Some(Tab::Oplog));
    assert_eq!(
        app.diff_target,
        DiffTarget::OpDiff {
            from: "op_2222bbbb3333cccc".to_owned(),
            to: None,
        }
    );
    assert!(app.diff_target.is_read_only());
    assert_eq!(app.diff_target_label, "op op_2222bbbb3..@");

    // Esc returns to Tab::Oplog with prior selection preserved
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Oplog);
    assert_eq!(app.oplog_selected, 1);

    // 2. Visual two-op compare via 'm'
    app.handle_key(key(KeyCode::Char('m')));
    let sel = app
        .oplog_target_select
        .as_ref()
        .expect("oplog_target_select should be active");
    assert_eq!(sel.source_index, 1);
    assert_eq!(sel.source_op_id, "op_2222bbbb3333cccc");

    // Self-compare guard
    let mut sel_same = app.oplog_target_select.take().unwrap();
    sel_same.target_index = 1;
    app.oplog_target_select = Some(sel_same);
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Oplog);
    assert!(
        banner_msg(&app).contains("target operation cannot be the same as source operation"),
        "unexpected banner: {:?}",
        app.banner
    );

    // Move target to index 2 ('G') and verify [SRC] / [DST->] badges
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.oplog_target_select.as_ref().unwrap().target_index, 2);
    let selecting_screen = render_text(&app, 140, 28);
    assert!(
        selecting_screen.contains("[SRC]") && selecting_screen.contains("[DST->]"),
        "expected [SRC] and [DST->] badges in Oplog:\n{selecting_screen}"
    );
    assert!(
        selecting_screen.contains("Select Compare Target for op"),
        "expected Compare selection title in Oplog:\n{selecting_screen}"
    );

    // Confirm with Enter -> opens DiffTarget::OpDiff { from, to: Some(to) }
    app.handle_key(key(KeyCode::Enter));
    assert!(app.oplog_target_select.is_none());
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(
        app.diff_target,
        DiffTarget::OpDiff {
            from: "op_2222bbbb3333cccc".to_owned(),
            to: Some("op_1111aaaa2222bbbb".to_owned()),
        }
    );
    assert!(app.diff_target.is_read_only());
    assert_eq!(app.diff_target_label, "op op_2222bbbb3..op_1111aaaa2");

    // Esc returns to Tab::Oplog with original source index preserved
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Oplog);
    assert_eq!(app.oplog_selected, 1);

    // Cancel visual selection with Esc restores oplog_selected
    app.handle_key(key(KeyCode::Char('m')));
    app.handle_key(key(KeyCode::Char('g')));
    app.handle_key(key(KeyCode::Esc));
    assert!(app.oplog_target_select.is_none());
    assert_eq!(app.oplog_selected, 1);
}

#[test]
fn op_restore_confirm_modal_d_shortcut_opens_readonly_diff_without_restoring() {
    let mut app = offline_app();
    app.oplog = OpLogData {
        operations: sample_oplog_entries(),
    };
    app.active_tab = Tab::Oplog;
    app.oplog_selected = 2;

    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: "Dry-Run Preview: ord op restore".to_owned(),
        header: "Target op: op_1111aaaa2222bbbb".to_owned(),
        lines: vec!["Target op: op_1111aaaa2222bbbb".to_owned()],
        confirm_prompt:
            "Press [y] to execute `ord op restore --json`, [d] to inspect diff, or [n]/[Esc] to cancel."
                .to_owned(),
        scroll: 0,
        action: ConfirmAction::OpRestore {
            op_id: "op_1111aaaa2222bbbb".to_owned(),
        },
    }));

    let modal_screen = render_text(&app, 120, 28);
    assert!(
        modal_screen.contains("[d] to inspect diff"),
        "expected [d] hint in OpRestore confirm modal:\n{modal_screen}"
    );

    // Pressing 'd' closes modal and opens OpDiff against @ without mutating
    app.handle_key(key(KeyCode::Char('d')));
    assert!(app.modal.is_none());
    assert!(app.latest_undo_confirm_req.is_none());
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(app.diff_return_tab, Some(Tab::Oplog));
    assert_eq!(
        app.diff_target,
        DiffTarget::OpDiff {
            from: "op_1111aaaa2222bbbb".to_owned(),
            to: None,
        }
    );
    assert!(app.diff_target.is_read_only());

    // Esc returns to Tab::Oplog with prior selection preserved
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Oplog);
    assert_eq!(app.oplog_selected, 2);

    // Non-OpRestore confirm modals must ignore 'd'
    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: "Dry-Run Preview: ord undo".to_owned(),
        header: "Undo preview".to_owned(),
        lines: vec!["Undo preview".to_owned()],
        confirm_prompt: "Press [y] to execute or [n]/[Esc] to cancel.".to_owned(),
        scroll: 0,
        action: ConfirmAction::Undo,
    }));
    app.handle_key(key(KeyCode::Char('d')));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    assert_eq!(app.active_tab, Tab::Oplog);
}

#[test]
fn keymap_remapping_hints_help_overlay_and_sanitization_work_for_new_actions() {
    let km = Keymap::default();
    assert_eq!(
        km.resolve(key(KeyCode::Char('m')), Tab::Log),
        Some(Action::LogCompare)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('D')), Tab::Oplog),
        Some(Action::OpDiff)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('m')), Tab::Oplog),
        Some(Action::OpCompare)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('d')), Tab::Oplog),
        Some(Action::OpenDiff)
    );

    // Config remapping works for all three actions
    let cfg = parse_config_str(
        r#"
[keys]
log_compare = "Alt+m"
op_diff = "Alt+d"
op_compare = "Alt+c"
"#,
    );
    assert!(cfg.warnings.is_empty(), "warnings: {:?}", cfg.warnings);
    assert_eq!(
        cfg.keymap.resolve(
            KeyEvent::new(KeyCode::Char('m'), KeyModifiers::ALT),
            Tab::Log
        ),
        Some(Action::LogCompare)
    );
    assert_eq!(
        cfg.keymap.resolve(
            KeyEvent::new(KeyCode::Char('d'), KeyModifiers::ALT),
            Tab::Oplog
        ),
        Some(Action::OpDiff)
    );
    assert_eq!(
        cfg.keymap.resolve(
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::ALT),
            Tab::Oplog
        ),
        Some(Action::OpCompare)
    );

    // Footer hints and help overlay expose new actions
    let log_hints = km.footer_hints(Tab::Log, PaneFocus::Left, false, 160);
    assert!(
        log_hints.contains("Compare"),
        "missing Compare hint in Log footer: {log_hints}"
    );
    let oplog_hints = km.footer_hints(Tab::Oplog, PaneFocus::Left, false, 160);
    assert!(
        oplog_hints.contains("Diff @") && oplog_hints.contains("Compare"),
        "missing Diff @ / Compare hints in Oplog footer: {oplog_hints}"
    );
    let help = km.help_entries().join("\n");
    assert!(help.contains("Compare Revs"), "help:\n{help}");
    assert!(help.contains("Op Diff @"), "help:\n{help}");
    assert!(help.contains("Compare Ops"), "help:\n{help}");

    // Sanitization strips ANSI/bidi sequences from range labels
    let mut app = offline_app();
    app.log = LogData {
        revisions: vec![
            make_rev("\x1b[31mrev_dirty_1\u{202E}", "chg1", "dirty1", false),
            make_rev("rev_clean_2\x1b[0m", "chg2", "clean2", false),
        ],
        ..LogData::default()
    };
    app.active_tab = Tab::Log;
    app.log_selected = 0;
    app.handle_key(key(KeyCode::Char('m')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Enter));
    let rendered = render_text(&app, 140, 28);
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains('\u{202E}'));
}
