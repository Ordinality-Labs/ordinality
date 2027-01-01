//! Unit and integration tests for zero-dependency OSC 52 clipboard encoding and tab-aware yank.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::clipboard::{
    base64_encode, encode_osc52, sanitize_clipboard_text, truncate_for_osc52, MAX_OSC52_RAW_BYTES,
};
use ord_tui::model::{
    AgentListData, AgentRunSummary, DiffData, DiffFile, EvologData, EvologEntry, FileListData,
    LogRevision, OpEntry, OpLogData, ProofIds, ProofShowData, ResolveConflict, ResolveListData,
    StatusChange, WorkspaceListData, WorkspaceStatusEntry,
};
use ord_tui::model_remote::{PrListData, PrSummary};
use ord_tui::terminal::write_osc52_to;
use ord_tui::ui;

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord-nonexistent-for-unit-test"),
        PathBuf::from("/tmp/ord-tui-unit"),
        "5s".to_owned(),
    )
}

fn render_to_string(app: &App) -> String {
    let backend = TestBackend::new(120, 32);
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

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

#[test]
fn osc52_base64_framing_tmux_sanitization_and_byte_cap() {
    // RFC 4648 base64 test vectors covering 0, 1, 2, and 3-byte remainders.
    assert_eq!(base64_encode(b""), "");
    assert_eq!(base64_encode(b"f"), "Zg==");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    assert_eq!(base64_encode(b"foo"), "Zm9v");
    assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");

    // Standard OSC 52 sequence without tmux wrapping.
    assert_eq!(encode_osc52("hello", false), "\x1b]52;c;aGVsbG8=\x07");

    // Tmux DCS passthrough doubles ESC and wraps in ESC P tmux; ... ESC \.
    assert_eq!(
        encode_osc52("hello", true),
        "\x1bPtmux;\x1b\x1b]52;c;aGVsbG8=\x07\x1b\\"
    );

    // Untrusted repository strings with ESC, BEL, C0/C1, DEL, and Unicode bidi/separators
    // have all unsafe characters stripped before base64 encoding.
    let hostile = "src/\x1b]52;c;evil\x07\x00\r\n\t\x7f\u{0085}\u{009b}\u{202e}\u{2028}ok.rs";
    let cleaned = sanitize_clipboard_text(hostile);
    assert_eq!(cleaned, "src/]52;c;evilok.rs");
    let seq = encode_osc52(hostile, false);
    assert_eq!(
        seq,
        format!("\x1b]52;c;{}\x07", base64_encode(b"src/]52;c;evilok.rs"))
    );
    // Framed sequence must contain exactly one leading ESC and one trailing BEL.
    assert_eq!(seq.matches('\x1b').count(), 1);
    assert_eq!(seq.matches('\x07').count(), 1);

    // Payload cap enforces <= MAX_OSC52_RAW_BYTES on a valid UTF-8 boundary.
    let oversized_ascii = "a".repeat(MAX_OSC52_RAW_BYTES + 128);
    let capped_ascii = truncate_for_osc52(&oversized_ascii);
    assert_eq!(capped_ascii.len(), MAX_OSC52_RAW_BYTES);
    let capped_seq = encode_osc52(&oversized_ascii, false);
    assert!(capped_seq.len() <= 100_000);

    // Multibyte UTF-8 characters (3 bytes each) never split mid-codepoint.
    let oversized_utf8 = "€".repeat((MAX_OSC52_RAW_BYTES / 3) + 10);
    let capped_utf8 = truncate_for_osc52(&oversized_utf8);
    assert!(capped_utf8.len() <= MAX_OSC52_RAW_BYTES);
    assert_eq!(capped_utf8.len() % 3, 0);

    // write_osc52_to writes the exact encoded bytes to any io::Write sink.
    let mut buf = Vec::new();
    write_osc52_to(&mut buf, "chg-1234", false).expect("write OSC 52");
    assert_eq!(
        String::from_utf8(buf).expect("utf8"),
        encode_osc52("chg-1234", false)
    );
}

#[test]
fn clipboard_yank_c_and_ctrl_y_resolve_each_tab_and_preserve_guards() {
    let mut app = App::new_offline(dummy_client(), Some(PathBuf::from("/tmp/bundle.ordp")));

    // Populate representative selections across all 11 tabs.
    app.status.changes = vec![StatusChange {
        path: "src/main.rs".to_owned(),
        kind: "modified".to_owned(),
        line_endings: None,
    }];
    app.log.revisions = vec![LogRevision {
        change_id: "chg-log-1234".to_owned(),
        revision: "rev-log-9999".to_owned(),
        parents: vec![],
        effective_parents: vec![],
        time: 0,
        timestamp: String::new(),
        signer: "alice".to_owned(),
        agent_run: None,
        tag: None,
        description: "desc".to_owned(),
        working_copy: true,
        has_conflict: false,
        branches: vec![],
        remotes: vec![],
        tags: vec![],
    }];
    app.diff = DiffData {
        files: vec![DiffFile {
            path: "src/diff_file.rs".to_owned(),
            change: "modified".to_owned(),
            binary: false,
            insertions: Some(1),
            deletions: Some(0),
            old_path: None,
            patch: None,
        }],
        ..DiffData::default()
    };
    app.files = FileListData {
        revision: String::new(),
        files: vec!["src/blame_target.rs".to_owned()],
        conflicted: vec![],
    };
    app.evolog = EvologData {
        revision: String::new(),
        entries: vec![EvologEntry {
            change_id: "chg-evo-5678".to_owned(),
            revision: "rev-evo-1111".to_owned(),
            timestamp: String::new(),
            signer: "alice".to_owned(),
            op_id: None,
            op_type: None,
            tags: vec![],
            description: String::new(),
            predecessors: vec![],
            is_working_copy: false,
        }],
    };
    app.conflicts = ResolveListData {
        conflicts: vec![ResolveConflict {
            path: "src/conflict.rs".to_owned(),
            kind: "text".to_owned(),
            origin: None,
            multi_sided: false,
            modified_on_disk: false,
            hunk_count: Some(1),
            sides: vec![],
        }],
        ..ResolveListData::default()
    };
    app.agents = AgentListData {
        runs: vec![AgentRunSummary {
            run_id: "run-agent-42".to_owned(),
            workload: None,
            status: "ok".to_owned(),
            started_at: String::new(),
            ended_at: None,
            operations: 1,
            undone: false,
            duration_secs: None,
            description: None,
            command: None,
            exit_code: None,
        }],
    };
    app.proof_show = Some(ProofShowData {
        diagnostic_only: false,
        schema: None,
        ids: Some(ProofIds {
            bundle_id: Some("bundle-abc".to_owned()),
            proof_digest: None,
            change_id: None,
        }),
    });
    app.pr_list = PrListData {
        requests: vec![
            PrSummary {
                number: 101,
                title: "With URL".to_owned(),
                url: "https://example.com/org/repo/pull/101".to_owned(),
                ..PrSummary::default()
            },
            PrSummary {
                number: 202,
                title: "Number fallback".to_owned(),
                url: String::new(),
                ..PrSummary::default()
            },
        ],
        ..PrListData::default()
    };
    app.workspaces = WorkspaceListData {
        workspaces: vec![
            WorkspaceStatusEntry {
                name: "ws-alpha".to_owned(),
                path: Some("/tmp/ws-alpha".to_owned()),
                ..WorkspaceStatusEntry::default()
            },
            WorkspaceStatusEntry {
                name: String::new(),
                path: Some("/tmp/ws-fallback".to_owned()),
                ..WorkspaceStatusEntry::default()
            },
        ],
    };
    app.oplog = OpLogData {
        operations: vec![OpEntry {
            op_id: "op-deadbeef".to_owned(),
            op_type: "save".to_owned(),
            ..OpEntry::default()
        }],
    };

    let cases: &[(Tab, KeyEvent, &str)] = &[
        (Tab::Status, key(KeyCode::Char('C')), "src/main.rs"),
        (Tab::Log, ctrl('y'), "chg-log-1234"),
        (Tab::Diff, key(KeyCode::Char('C')), "src/diff_file.rs"),
        (Tab::Blame, ctrl('y'), "src/blame_target.rs"),
        (Tab::Evolog, key(KeyCode::Char('C')), "chg-evo-5678"),
        (Tab::Conflicts, ctrl('y'), "src/conflict.rs"),
        (Tab::Agents, key(KeyCode::Char('C')), "run-agent-42"),
        (Tab::ProofAndWaves, ctrl('y'), "bundle-abc"),
        (
            Tab::PullRequests,
            key(KeyCode::Char('C')),
            "https://example.com/org/repo/pull/101",
        ),
        (Tab::Workspaces, ctrl('y'), "ws-alpha"),
        (Tab::Oplog, key(KeyCode::Char('C')), "op-deadbeef"),
    ];

    for &(tab, trigger, expected) in cases {
        app.active_tab = tab;
        app.handle_key(trigger);
        assert_eq!(
            app.take_pending_clipboard().as_deref(),
            Some(expected),
            "unexpected clipboard payload for {tab:?}"
        );
        // Drained after take_pending_clipboard().
        assert_eq!(app.take_pending_clipboard(), None);
        let banner = app.banner.as_ref().expect("status banner set");
        assert!(!banner.is_error);
        assert!(
            banner.message.contains("copied") && banner.message.contains(expected),
            "unexpected banner for {tab:?}: {}",
            banner.message
        );
    }

    // PullRequests falls back to PR number when URL is empty.
    app.active_tab = Tab::PullRequests;
    app.pr_selected = 1;
    app.handle_key(ctrl('y'));
    assert_eq!(app.take_pending_clipboard().as_deref(), Some("202"));

    // Workspaces falls back to path when name is empty.
    app.active_tab = Tab::Workspaces;
    app.workspace_selected = 1;
    app.handle_key(key(KeyCode::Char('C')));
    assert_eq!(
        app.take_pending_clipboard().as_deref(),
        Some("/tmp/ws-fallback")
    );

    // Filter editing guard: typing 'C' appends to filter instead of triggering clipboard yank.
    app.active_tab = Tab::Status;
    app.handle_key(key(KeyCode::Char('/')));
    assert!(app.filter_editing);
    app.handle_key(key(KeyCode::Char('C')));
    assert_eq!(app.active_filter(), "C");
    assert_eq!(app.take_pending_clipboard(), None);
    app.handle_key(key(KeyCode::Esc));

    // Help overlay documents the C / Ctrl+y clipboard shortcut next to mouse controls.
    app.show_help = true;
    let help_screen = render_to_string(&app);
    assert!(
        help_screen.contains("C / Ctrl+y"),
        "expected C / Ctrl+y in help overlay:\n{help_screen}"
    );
    assert!(
        help_screen.contains("OSC 52"),
        "expected OSC 52 description in help overlay:\n{help_screen}"
    );
}

#[test]
fn clipboard_yank_handles_empty_selection_and_control_only_strings_gracefully() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Status;
    app.handle_key(key(KeyCode::Char('C')));
    assert_eq!(app.take_pending_clipboard(), None);
    let banner = app.banner.as_ref().expect("banner on empty selection");
    assert!(!banner.is_error);
    assert_eq!(banner.message, "nothing selected to copy");

    // Control-only identifier sanitizes to empty and does not emit an empty OSC 52 sequence.
    app.status.changes = vec![StatusChange {
        path: "\x1b\x07\r\n".to_owned(),
        kind: "modified".to_owned(),
        line_endings: None,
    }];
    app.handle_key(ctrl('y'));
    assert_eq!(app.take_pending_clipboard(), None);
    let banner = app.banner.as_ref().expect("banner on control-only string");
    assert!(!banner.is_error);
    assert_eq!(banner.message, "nothing selected to copy");
}

#[test]
fn clipboard_yank_blame_left_vs_right_pane_and_fallbacks() {
    use ord_tui::app::PaneFocus;
    use ord_tui::model::{BlameData, BlameLine};

    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Blame;
    app.files = FileListData {
        revision: "rev1".to_owned(),
        files: vec!["src/blame_target.rs".to_owned()],
        conflicted: vec![],
    };
    app.blame = BlameData {
        revision: "rev1".to_owned(),
        path: "src/blame_target.rs".to_owned(),
        lines: vec![
            BlameLine {
                line_number: 1,
                change_id: "chg_blame_1111".to_owned(),
                revision: "rev_blame_1111".to_owned(),
                timestamp: String::new(),
                signer: "alice".to_owned(),
                provenance: None,
                origin_path: None,
                content: "let a = 1;".to_owned(),
            },
            BlameLine {
                line_number: 2,
                change_id: String::new(),
                revision: "rev_blame_2222".to_owned(),
                timestamp: String::new(),
                signer: "bob".to_owned(),
                provenance: None,
                origin_path: None,
                content: "let b = 2;".to_owned(),
            },
            BlameLine {
                line_number: 3,
                change_id: String::new(),
                revision: String::new(),
                timestamp: String::new(),
                signer: "working copy".to_owned(),
                provenance: None,
                origin_path: None,
                content: "let c = 3;".to_owned(),
            },
        ],
    };

    // Left pane copies the tracked file path.
    app.focused_pane = PaneFocus::Left;
    app.handle_key(key(KeyCode::Char('C')));
    assert_eq!(
        app.take_pending_clipboard().as_deref(),
        Some("src/blame_target.rs")
    );

    // Right pane copies change_id when present.
    app.focused_pane = PaneFocus::Right;
    app.blame_line_selected = 0;
    app.handle_key(key(KeyCode::Char('C')));
    assert_eq!(
        app.take_pending_clipboard().as_deref(),
        Some("chg_blame_1111")
    );

    // Right pane falls back to revision when change_id is empty.
    app.blame_line_selected = 1;
    app.handle_key(ctrl('y'));
    assert_eq!(
        app.take_pending_clipboard().as_deref(),
        Some("rev_blame_2222")
    );

    // Right pane with empty change_id and revision emits nothing.
    app.blame_line_selected = 2;
    app.handle_key(key(KeyCode::Char('C')));
    assert_eq!(app.take_pending_clipboard(), None);
    let banner = app.banner.as_ref().expect("banner on empty blame line ID");
    assert!(!banner.is_error);
    assert_eq!(banner.message, "nothing selected to copy");
}
