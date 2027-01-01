mod common;

use std::path::PathBuf;

use common::render::{render_at, render_buffer};
use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::model::{BlameData, BlameDelegator, BlameLine, BlameProvenance, FileListData};

#[test]
fn blame_deserializes_legacy_and_provenance_payloads() {
    let legacy_json = r#"{
        "revision": "rev1",
        "path": "src/lib.rs",
        "lines": [
            {
                "line_number": 1,
                "change_id": "chg_11112222",
                "revision": "rev1",
                "timestamp": "2026-05-01T00:00:00Z",
                "signer": "alice",
                "content": "fn main() {}"
            }
        ]
    }"#;
    let legacy: BlameData = serde_json::from_str(legacy_json).expect("legacy blame JSON");
    assert_eq!(legacy.lines.len(), 1);
    assert_eq!(legacy.lines[0].provenance, None);
    assert_eq!(legacy.lines[0].signer, "alice");

    let enriched_json = r#"{
        "revision": "rev2",
        "path": "src/lib.rs",
        "lines": [
            {
                "line_number": 1,
                "change_id": "chg_aaaa1111",
                "revision": "rev2",
                "timestamp": "2026-05-02T00:00:00Z",
                "signer": "agent 42424242 ci-bot",
                "provenance": {
                    "signer_kind": "agent",
                    "key_id": "bbbb",
                    "key_id_prefix": "bbbb",
                    "is_local_device": false,
                    "label": null,
                    "trusted": true,
                    "revoked": false,
                    "revocation_reason": null,
                    "trust_status": "trusted",
                    "operation_tag": null,
                    "run_id": "4242",
                    "run_id_prefix": "4242",
                    "workload": "ci-bot",
                    "delegator": {
                        "key_id": "aaaa",
                        "key_id_prefix": "aaaa",
                        "label": "alice-laptop",
                        "trusted": true,
                        "revoked": false,
                        "revocation_reason": null,
                        "trust_status": "trusted"
                    }
                },
                "content": "let x = 1;"
            }
        ]
    }"#;
    let enriched: BlameData = serde_json::from_str(enriched_json).expect("enriched blame JSON");
    assert_eq!(enriched.lines.len(), 1);
    let prov = enriched.lines[0]
        .provenance
        .as_ref()
        .expect("expected provenance");
    assert_eq!(prov.signer_kind, "agent");
    assert_eq!(prov.trust_status, "trusted");
    assert_eq!(prov.workload.as_deref(), Some("ci-bot"));
    assert_eq!(
        prov.delegator,
        Some(BlameDelegator {
            key_id: Some("aaaa".to_owned()),
            key_id_prefix: Some("aaaa".to_owned()),
            label: Some("alice-laptop".to_owned()),
            trusted: true,
            revoked: false,
            revocation_reason: None,
            trust_status: "trusted".to_owned(),
        })
    );
}

#[test]
fn render_blame_displays_distinct_provenance_indicators() {
    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    let mut app = App::new(client, None);
    app.active_tab = Tab::Blame;
    app.files = FileListData {
        revision: "rev5".to_owned(),
        files: vec!["src/app.rs".to_owned()],
        conflicted: vec![],
    };
    app.blame = BlameData {
        revision: "rev5".to_owned(),
        path: "src/app.rs".to_owned(),
        lines: vec![
            BlameLine {
                line_number: 1,
                change_id: "chg_1111aaaa".to_owned(),
                revision: "rev1".to_owned(),
                timestamp: "2026-05-01T00:00:00Z".to_owned(),
                signer: "alice".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "human".to_owned(),
                    trusted: true,
                    trust_status: "trusted".to_owned(),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: "human trusted".to_owned(),
            },
            BlameLine {
                line_number: 2,
                change_id: "chg_2222bbbb".to_owned(),
                revision: "rev2".to_owned(),
                timestamp: "2026-05-02T00:00:00Z".to_owned(),
                signer: "bob".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "human".to_owned(),
                    trusted: false,
                    trust_status: "untrusted".to_owned(),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: "human untrusted".to_owned(),
            },
            BlameLine {
                line_number: 3,
                change_id: "chg_3333cccc".to_owned(),
                revision: "rev3".to_owned(),
                timestamp: "2026-05-03T00:00:00Z".to_owned(),
                signer: "charlie".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "human".to_owned(),
                    revoked: true,
                    revocation_reason: Some("lost-key".to_owned()),
                    trust_status: "revoked".to_owned(),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: "human revoked".to_owned(),
            },
            BlameLine {
                line_number: 4,
                change_id: "chg_4444dddd".to_owned(),
                revision: "rev4".to_owned(),
                timestamp: "2026-05-04T00:00:00Z".to_owned(),
                signer: "agent ci-bot".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "agent".to_owned(),
                    trusted: true,
                    trust_status: "trusted".to_owned(),
                    workload: Some("ci-bot".to_owned()),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: "agent trusted".to_owned(),
            },
            BlameLine {
                line_number: 5,
                change_id: "chg_5555eeee".to_owned(),
                revision: "rev5".to_owned(),
                timestamp: "2026-05-05T00:00:00Z".to_owned(),
                signer: "working copy".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "working_copy".to_owned(),
                    trust_status: "unsaved".to_owned(),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: "unsaved line".to_owned(),
            },
            BlameLine {
                line_number: 6,
                change_id: "chg_6666ffff".to_owned(),
                revision: "rev6".to_owned(),
                timestamp: "2026-05-06T00:00:00Z".to_owned(),
                signer: "legacy".to_owned(),
                provenance: None,
                origin_path: None,
                content: "legacy line".to_owned(),
            },
        ],
    };

    let rendered = render_at(&app, 140, 20);

    assert!(
        rendered.contains("[H:ok]"),
        "missing [H:ok] in:\n{rendered}"
    );
    assert!(rendered.contains("[H:?]"), "missing [H:?] in:\n{rendered}");
    assert!(rendered.contains("[H:!]"), "missing [H:!] in:\n{rendered}");
    assert!(
        rendered.contains("[A:ok]"),
        "missing [A:ok] in:\n{rendered}"
    );
    assert!(rendered.contains("[WC]"), "missing [WC] in:\n{rendered}");
    assert!(rendered.contains("[?:?]"), "missing [?:?] in:\n{rendered}");
}

#[test]
fn render_blame_syntax_highlights_code_and_respects_fallbacks_and_sanitization() {
    use ratatui::style::{Color, Modifier};

    let render_blame = |path: &str, content: &str| {
        let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
        let mut app = App::new_offline(client, None);
        app.active_tab = Tab::Blame;
        app.files = FileListData {
            revision: "rev1".to_owned(),
            files: vec![path.to_owned()],
            conflicted: vec![],
        };
        app.blame = BlameData {
            revision: "rev1".to_owned(),
            path: path.to_owned(),
            lines: vec![BlameLine {
                line_number: 1,
                change_id: "chg_1111aaaa".to_owned(),
                revision: "rev1".to_owned(),
                timestamp: "2026-05-01T00:00:00Z".to_owned(),
                signer: "alice".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "human".to_owned(),
                    trusted: true,
                    trust_status: "trusted".to_owned(),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: content.to_owned(),
            }],
        };
        render_buffer(&app, 160, 16)
    };

    let find_row = |buf: &ratatui::buffer::Buffer, needle: &str| -> (u16, String) {
        for y in 0..buf.area.height {
            let row: String = (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect();
            if row.contains(needle) {
                return (y, row);
            }
        }
        panic!("expected `{needle}` in rendered blame buffer");
    };

    let col_of = |row: &str, needle: &str| -> u16 {
        let byte_idx = row
            .find(needle)
            .unwrap_or_else(|| panic!("expected `{needle}` in row `{row}`"));
        row[..byte_idx].chars().count() as u16
    };

    // Known language (.rs): highlights keyword, type, string, number, comment while preserving [H:ok].
    let rs_buf = render_blame("src/lib.rs", "let count: usize = 42; // \"ok\"");
    let (y, row) = find_row(&rs_buf, "let count: usize = 42;");
    assert!(row.contains("[H:ok]"));
    assert_eq!(rs_buf[(col_of(&row, "[H:ok]"), y)].fg, Color::Green);
    assert_eq!(rs_buf[(col_of(&row, "let"), y)].fg, Color::Magenta);
    assert_eq!(rs_buf[(col_of(&row, "usize"), y)].fg, Color::Blue);
    assert_eq!(rs_buf[(col_of(&row, "42"), y)].fg, Color::Cyan);
    let comment_col = col_of(&row, "//");
    assert_eq!(rs_buf[(comment_col, y)].fg, Color::DarkGray);
    assert!(rs_buf[(comment_col, y)].modifier.contains(Modifier::DIM));

    // Unknown extension (.txt): falls back to plain unstyled code.
    let txt_buf = render_blame("notes.txt", "let count: usize = 42;");
    let (ty, trow) = find_row(&txt_buf, "let count: usize = 42;");
    assert_eq!(txt_buf[(col_of(&trow, "let"), ty)].fg, Color::Reset);
    assert_eq!(txt_buf[(col_of(&trow, "42"), ty)].fg, Color::Reset);

    // Oversized line (> 1024 bytes) in a .rs file: falls back to plain unstyled code.
    let long_line = format!("let x = {};", "9".repeat(1030));
    let long_buf = render_blame("src/big.rs", &long_line);
    let (ly, lrow) = find_row(&long_buf, "let x = 999");
    assert_eq!(long_buf[(col_of(&lrow, "let"), ly)].fg, Color::Reset);

    // Control and bidi characters are sanitized before tokenization.
    let unsafe_buf = render_blame("src/unsafe.rs", "let s = \"\x1b[31m\u{202e}hi\";");
    let (uy, urow) = find_row(&unsafe_buf, "let s = \"\\x1b[31m\\xe2\\x80\\xaehi\";");
    assert_eq!(unsafe_buf[(col_of(&urow, "let"), uy)].fg, Color::Magenta);
    assert_eq!(unsafe_buf[(col_of(&urow, "\"\\x1b"), uy)].fg, Color::Yellow);
    assert!(!urow.contains('\x1b'));
    assert!(!urow.contains('\u{202e}'));
}

fn make_blame_line(idx: usize, change_id: &str, revision: &str, content: &str) -> BlameLine {
    BlameLine {
        line_number: (idx + 1) as u64,
        change_id: change_id.to_owned(),
        revision: revision.to_owned(),
        timestamp: "2026-05-01T00:00:00Z".to_owned(),
        signer: "alice".to_owned(),
        provenance: Some(BlameProvenance {
            signer_kind: "human".to_owned(),
            trusted: true,
            trust_status: "trusted".to_owned(),
            ..BlameProvenance::default()
        }),
        origin_path: None,
        content: content.to_owned(),
    }
}

#[test]
fn blame_cursor_navigation_viewport_clamping_highlight_mouse_and_reset() {
    use crossterm::event::{
        KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
    };
    use ord_tui::app::PaneFocus;

    let key = |code: KeyCode| KeyEvent::new(code, KeyModifiers::NONE);
    let ctrl = |c: char| KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL);

    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    let mut app = App::new_offline(client, None);
    app.active_tab = Tab::Blame;
    app.files = FileListData {
        revision: "rev30".to_owned(),
        files: vec!["src/a.rs".to_owned(), "src/b.rs".to_owned()],
        conflicted: vec![],
    };
    app.blame = BlameData {
        revision: "rev30".to_owned(),
        path: "src/a.rs".to_owned(),
        lines: (0..30)
            .map(|i| {
                let text = if i == 18 {
                    "let needle_target = 18;".to_owned()
                } else {
                    format!("let line_{i} = {i};")
                };
                make_blame_line(i, &format!("chg_{i:08x}"), &format!("rev_{i:08x}"), &text)
            })
            .collect(),
    };

    // Left pane focused initially: no right-pane highlight, title advertises blame shortcuts.
    let left_buf = render_buffer(&app, 140, 14);
    let left_screen = render_at(&app, 140, 14);
    assert!(
        left_screen.contains("Enter: diff, e: evolog, C: copy, h/l: pan, W: wrap"),
        "expected blame shortcuts in right-pane title:\n{left_screen}"
    );
    let find_row = |buf: &ratatui::buffer::Buffer, needle: &str| -> (u16, u16) {
        for y in 0..buf.area.height {
            let row: String = (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect();
            if let Some(byte_idx) = row.find(needle) {
                return (row[..byte_idx].chars().count() as u16, y);
            }
        }
        panic!("expected `{needle}` in rendered buffer");
    };
    let (x0, y0) = find_row(&left_buf, "let line_0 = 0;");
    assert_ne!(left_buf[(x0, y0)].bg, app.theme.highlight_bg);

    // Pressing Enter on Left pane with loaded blame lines focuses Right pane.
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Blame);
    assert_eq!(app.focused_pane, PaneFocus::Right);
    assert_eq!(app.blame_line_selected, 0);

    // With Right pane focused, line 0 is highlighted and line 1 is not.
    let right_buf = render_buffer(&app, 140, 14);
    let (rx0, ry0) = find_row(&right_buf, "let line_0 = 0;");
    let (rx1, ry1) = find_row(&right_buf, "let line_1 = 1;");
    assert_eq!(right_buf[(rx0, ry0)].bg, app.theme.highlight_bg);
    assert_ne!(right_buf[(rx1, ry1)].bg, app.theme.highlight_bg);

    // Move down past the viewport and verify blame_scroll keeps cursor visible.
    let viewport = usize::from(app.viewport_height.get().max(1));
    for _ in 0..(viewport + 3) {
        app.handle_key(key(KeyCode::Char('j')));
    }
    assert_eq!(app.blame_line_selected, viewport + 3);
    assert!(
        usize::from(app.blame_scroll) <= app.blame_line_selected
            && app.blame_line_selected < usize::from(app.blame_scroll) + viewport,
        "cursor {} outside viewport [{}..{})",
        app.blame_line_selected,
        app.blame_scroll,
        usize::from(app.blame_scroll) + viewport
    );

    // Move up by 1 and verify cursor decrements.
    app.handle_key(key(KeyCode::Char('k')));
    assert_eq!(app.blame_line_selected, viewport + 2);

    // Jump to bottom (G) and top (g).
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.blame_line_selected, 29);
    assert!(usize::from(app.blame_scroll) + viewport >= 30);

    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.blame_line_selected, 0);
    assert_eq!(app.blame_scroll, 0);

    // Half-page down and half-page up.
    app.handle_key(ctrl('d'));
    assert!(app.blame_line_selected > 0);
    let after_half_down = app.blame_line_selected;
    app.handle_key(ctrl('u'));
    assert!(app.blame_line_selected < after_half_down);

    // In-pane search syncs blame_line_selected to the matched line (line 18).
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "needle_target".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.blame_line_selected, 18);

    // Render to populate right_pane layout, then click row 2 in unwrapped mode.
    let _ = render_buffer(&app, 140, 14);
    let scroll_before_click = usize::from(app.blame_scroll);
    let click_event = |col: u16, row: u16| MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: col,
        row,
        modifiers: KeyModifiers::NONE,
    };
    // Right pane starts at 28% of 140 (~39), inner_y starts below tab bar + border.
    let (_, row0_y) = find_row(&right_buf, "let line_0 = 0;");
    app.handle_mouse(click_event(60, row0_y + 2));
    assert_eq!(app.focused_pane, PaneFocus::Right);
    assert_eq!(app.blame_line_selected, scroll_before_click + 2);

    // With wrap_code active, clicking right pane does NOT overwrite blame_line_selected from raw row offset.
    let selected_before_wrap_click = app.blame_line_selected;
    app.wrap_code = true;
    app.handle_mouse(click_event(60, row0_y));
    assert_eq!(app.blame_line_selected, selected_before_wrap_click);
    app.wrap_code = false;

    // Switching tracked files on Left pane resets blame_line_selected to 0.
    app.focused_pane = PaneFocus::Left;
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.blame_file_selected, 1);
    assert_eq!(app.blame_line_selected, 0);
}

#[test]
fn blame_enter_diff_and_e_evolog_jumps_and_empty_revision_guards() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ord_tui::app::{PaneFocus, TabLoadState};

    let key = |code: KeyCode| KeyEvent::new(code, KeyModifiers::NONE);

    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    let mut app = App::new_offline(client, None);
    app.active_tab = Tab::Blame;
    app.files = FileListData {
        revision: "rev2".to_owned(),
        files: vec!["src/lib.rs".to_owned()],
        conflicted: vec![],
    };

    // Guard: empty blame.lines does not focus Right pane on Enter or switch tabs on Enter/e.
    app.focused_pane = PaneFocus::Left;
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Blame);
    assert_eq!(app.focused_pane, PaneFocus::Left);

    app.focused_pane = PaneFocus::Right;
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Blame);
    app.handle_key(key(KeyCode::Char('e')));
    assert_eq!(app.active_tab, Tab::Blame);

    // Populate one committed line and one working-copy line with empty revision.
    app.blame = BlameData {
        revision: "rev2".to_owned(),
        path: "src/lib.rs".to_owned(),
        lines: vec![
            make_blame_line(0, "chg_aaaa1111", "rev_111122223333", "fn committed() {}"),
            make_blame_line(1, "chg_wc", "", "fn unsaved() {}"),
        ],
    };

    // Guard: empty revision on line 1 does not switch to Diff or Evolog.
    app.focused_pane = PaneFocus::Right;
    app.blame_line_selected = 1;
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Blame);
    assert_eq!(app.focused_pane, PaneFocus::Right);
    app.handle_key(key(KeyCode::Char('e')));
    assert_eq!(app.active_tab, Tab::Blame);
    assert_eq!(app.focused_pane, PaneFocus::Right);

    // Non-empty revision on line 0: Enter jumps to Tab::Diff for that revision.
    app.blame_line_selected = 0;
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Diff);
    assert_eq!(app.focused_pane, PaneFocus::Left);
    assert_eq!(
        app.diff_target,
        ord_tui::model_diff::DiffTarget::Revision {
            rev: "rev_111122223333".to_owned(),
            read_only: false,
        }
    );
    assert!(app.diff_target_label.contains("rev_11112222"));

    // Return to Blame right pane: 'e' jumps to Tab::Evolog for that revision.
    app.active_tab = Tab::Blame;
    app.focused_pane = PaneFocus::Right;
    app.blame_line_selected = 0;
    app.handle_key(key(KeyCode::Char('e')));
    assert_eq!(app.active_tab, Tab::Evolog);
    assert_eq!(app.focused_pane, PaneFocus::Left);
    assert_eq!(app.tab_states[Tab::Evolog.index()], TabLoadState::Loading);
}
