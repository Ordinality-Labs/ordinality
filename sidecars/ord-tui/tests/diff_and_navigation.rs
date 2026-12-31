//! Tests for TUI-native intraline diff highlights, header styling,
//! sanitization, horizontal scrolling, wrap toggling, hunk/conflict jumps,
//! and help modal documentation.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier};
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::model::{
    BlameData, BlameLine, DiffData, DiffFile, DiffSummary, FileListData, ResolveConflict,
    ResolveListData, ResolveShowEntry, ResolveSideSummary,
};
use ord_tui::ui;

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord-nonexistent-for-unit-test"),
        PathBuf::from("/tmp/ord-tui-diff-nav"),
        "5s".to_owned(),
    )
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn render_buffer(app: &App, width: u16, height: u16) -> Buffer {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    terminal.backend().buffer().clone()
}

fn buffer_to_string(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn row_text(buf: &Buffer, y: u16) -> String {
    (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect()
}

fn col_of(row: &str, needle: &str) -> u16 {
    let byte_idx = row
        .find(needle)
        .unwrap_or_else(|| panic!("expected `{needle}` in row `{row}`"));
    row[..byte_idx].chars().count() as u16
}

fn find_substring_in_buffer(buf: &Buffer, needle: &str) -> Option<(u16, u16)> {
    for y in 0..buf.area.height {
        let row = row_text(buf, y);
        if let Some(byte_idx) = row.find(needle) {
            return Some((row[..byte_idx].chars().count() as u16, y));
        }
    }
    None
}

fn make_diff_app(files: Vec<DiffFile>) -> App {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Diff;
    app.diff = DiffData {
        summary: DiffSummary {
            files: files.len() as u64,
            insertions: 1,
            deletions: 1,
        },
        files,
        ..DiffData::default()
    };
    app
}

fn make_diff_file(path: &str, patch: &str) -> DiffFile {
    DiffFile {
        path: path.to_owned(),
        old_path: None,
        change: "modified".to_owned(),
        binary: false,
        insertions: Some(1),
        deletions: Some(1),
        patch: Some(patch.to_owned()),
    }
}

#[test]
fn paired_diff_lines_render_intraline_emphasis_and_distinct_headers() {
    let patch = concat!(
        "diff --ord a/src/lib.rs b/src/lib.rs\n",
        "--- a/src/lib.rs\n",
        "+++ b/src/lib.rs\n",
        "@@ -1,3 +1,3 @@\n",
        " fn greet() {\n",
        "-    let value = old_name();\n",
        "\\ No newline at end of file\n",
        "+    let value = new_name();\n",
        " }\n",
    );
    let app = make_diff_app(vec![make_diff_file("src/lib.rs", patch)]);
    let buf = render_buffer(&app, 120, 24);

    // File headers: bold yellow.
    for header in ["diff --ord", "--- a/src/lib.rs", "+++ b/src/lib.rs"] {
        let (x, y) = find_substring_in_buffer(&buf, header)
            .unwrap_or_else(|| panic!("expected header `{header}` in buffer"));
        let cell = &buf[(x, y)];
        assert_eq!(cell.fg, Color::Yellow, "header `{header}` should be yellow");
        assert!(
            cell.modifier.contains(Modifier::BOLD),
            "header `{header}` should be bold"
        );
    }

    // Hunk header: bold cyan.
    let (hx, hy) = find_substring_in_buffer(&buf, "@@ -1,3 +1,3 @@").expect("hunk header");
    assert_eq!(buf[(hx, hy)].fg, Color::Cyan);
    assert!(buf[(hx, hy)].modifier.contains(Modifier::BOLD));

    // No-newline marker: dark gray dim italic.
    let (nx, ny) =
        find_substring_in_buffer(&buf, "\\ No newline at end of file").expect("no-newline marker");
    assert_eq!(buf[(nx, ny)].fg, Color::DarkGray);
    assert!(buf[(nx, ny)].modifier.contains(Modifier::DIM));
    assert!(buf[(nx, ny)].modifier.contains(Modifier::ITALIC));

    // Context line: `fn` keyword is syntax-highlighted (magenta on dark theme).
    let (fn_x, fn_y) = find_substring_in_buffer(&buf, " fn greet() {").expect("context line");
    let fn_row = row_text(&buf, fn_y);
    assert_eq!(buf[(col_of(&fn_row, "fn"), fn_y)].fg, Color::Magenta);
    assert_eq!(buf[(fn_x, fn_y)].fg, Color::Reset);

    // Deleted line: prefix and unchanged `value` are red, `let` keyword is magenta,
    // and changed `old_name` is red + REVERSED | BOLD.
    let (del_x, del_y) = find_substring_in_buffer(&buf, "-    let value = old_name();")
        .expect("deleted line in buffer");
    let del_prefix = &buf[(del_x, del_y)];
    assert_eq!(del_prefix.fg, Color::Red);
    assert!(!del_prefix.modifier.contains(Modifier::REVERSED));

    let del_row = row_text(&buf, del_y);
    let del_let_col = col_of(&del_row, "let");
    assert_eq!(buf[(del_let_col, del_y)].fg, Color::Magenta);
    assert!(!buf[(del_let_col, del_y)]
        .modifier
        .contains(Modifier::REVERSED));

    let del_val_col = col_of(&del_row, "value");
    assert_eq!(buf[(del_val_col, del_y)].fg, Color::Red);
    assert!(!buf[(del_val_col, del_y)]
        .modifier
        .contains(Modifier::REVERSED));

    let del_old_col = col_of(&del_row, "old_name");
    assert_eq!(buf[(del_old_col, del_y)].fg, Color::Red);
    assert!(buf[(del_old_col, del_y)]
        .modifier
        .contains(Modifier::REVERSED));
    assert!(buf[(del_old_col, del_y)].modifier.contains(Modifier::BOLD));

    // Added line: prefix and unchanged `value` are green, `let` keyword is magenta,
    // and changed `new_name` is green + REVERSED | BOLD.
    let (add_x, add_y) = find_substring_in_buffer(&buf, "+    let value = new_name();")
        .expect("added line in buffer");
    let add_prefix = &buf[(add_x, add_y)];
    assert_eq!(add_prefix.fg, Color::Green);
    assert!(!add_prefix.modifier.contains(Modifier::REVERSED));

    let add_row = row_text(&buf, add_y);
    let add_let_col = col_of(&add_row, "let");
    assert_eq!(buf[(add_let_col, add_y)].fg, Color::Magenta);
    assert!(!buf[(add_let_col, add_y)]
        .modifier
        .contains(Modifier::REVERSED));

    let add_val_col = col_of(&add_row, "value");
    assert_eq!(buf[(add_val_col, add_y)].fg, Color::Green);
    assert!(!buf[(add_val_col, add_y)]
        .modifier
        .contains(Modifier::REVERSED));

    let add_new_col = col_of(&add_row, "new_name");
    assert_eq!(buf[(add_new_col, add_y)].fg, Color::Green);
    assert!(buf[(add_new_col, add_y)]
        .modifier
        .contains(Modifier::REVERSED));
    assert!(buf[(add_new_col, add_y)].modifier.contains(Modifier::BOLD));
}

#[test]
fn oversized_runs_and_lines_fall_back_to_whole_line_styling() {
    // 65 deleted + 65 added lines exceeds the 64-line intraline run cap.
    let mut big_run_patch = String::from("@@ -1,65 +1,65 @@\n");
    for i in 0..65 {
        big_run_patch.push_str(&format!("-let item_{i} = old_val;\n"));
    }
    for i in 0..65 {
        big_run_patch.push_str(&format!("+let item_{i} = new_val;\n"));
    }
    let app = make_diff_app(vec![make_diff_file("big_run.rs", &big_run_patch)]);
    let buf = render_buffer(&app, 120, 20);
    let (x, y) = find_substring_in_buffer(&buf, "old_val").expect("first deleted line");
    assert_eq!(buf[(x, y)].fg, Color::Red);
    assert!(
        !buf[(x, y)].modifier.contains(Modifier::REVERSED),
        "runs over 64 lines must fall back to whole-line styling"
    );

    // Paired lines exceeding 1024 bytes fall back to whole-line styling.
    let padding = "a".repeat(1030);
    let long_patch = format!("@@ -1,1 +1,1 @@\n-old_tok {padding}\n+new_tok {padding}\n");
    let app = make_diff_app(vec![make_diff_file("long_line.rs", &long_patch)]);
    let buf = render_buffer(&app, 120, 16);
    let (ox, oy) = find_substring_in_buffer(&buf, "old_tok").expect("oversized deleted line");
    assert_eq!(buf[(ox, oy)].fg, Color::Red);
    assert!(
        !buf[(ox, oy)].modifier.contains(Modifier::REVERSED),
        "lines over 1024 bytes must fall back to whole-line styling"
    );
    let (nx, ny) = find_substring_in_buffer(&buf, "new_tok").expect("oversized added line");
    assert_eq!(buf[(nx, ny)].fg, Color::Green);
    assert!(!buf[(nx, ny)].modifier.contains(Modifier::REVERSED));
}

#[test]
fn diff_and_blame_sanitize_control_bidi_and_tabs_before_rendering() {
    let patch = concat!(
        "@@ -1,1 +1,1 @@\n",
        "-\tlet a = \"\x1b[31m\u{202e}old\";\n",
        "+\tlet a = \"\x07new\";\n",
    );
    let app = make_diff_app(vec![make_diff_file("unsafe.rs", patch)]);
    let screen = buffer_to_string(&render_buffer(&app, 120, 16));
    assert!(
        screen.contains("-    let a = \"\\x1b[31m\\xe2\\x80\\xaeold\";"),
        "expected sanitized tab, ESC, and bidi override in diff:\n{screen}"
    );
    assert!(
        screen.contains("+    let a = \"\\x07new\";"),
        "expected sanitized tab and BEL in diff:\n{screen}"
    );
    assert!(!screen.contains('\x1b'));
    assert!(!screen.contains('\u{202e}'));
    assert!(!screen.contains('\x07'));

    let mut blame_app = App::new_offline(dummy_client(), None);
    blame_app.active_tab = Tab::Blame;
    blame_app.blame = BlameData {
        revision: "rev1".to_owned(),
        path: "unsafe.rs".to_owned(),
        lines: vec![BlameLine {
            line_number: 1,
            change_id: "chg12345".to_owned(),
            revision: "rev1".to_owned(),
            timestamp: "now".to_owned(),
            signer: "alice".to_owned(),
            origin_path: Some("unsafe.rs".to_owned()),
            content: "\t\x1b[32m\u{202e}safe_text".to_owned(),
            provenance: None,
        }],
    };
    let blame_screen = buffer_to_string(&render_buffer(&blame_app, 120, 16));
    assert!(
        blame_screen.contains("    \\x1b[32m\\xe2\\x80\\xaesafe_text"),
        "expected sanitized tab, ESC, and bidi override in blame:\n{blame_screen}"
    );
    assert!(!blame_screen.contains('\x1b'));
    assert!(!blame_screen.contains('\u{202e}'));
}

#[test]
fn diff_horizontal_scroll_wrap_toggle_and_file_switch_reset() {
    let wide_line = format!("@@ -1,1 +1,1 @@\n+{}TAIL_DIFF_MARKER\n", "x".repeat(90));
    let mut app = make_diff_app(vec![
        make_diff_file("wide.rs", &wide_line),
        make_diff_file("second.rs", "@@ -1,1 +1,1 @@\n+short\n"),
    ]);

    // Initially wrap is off and hscroll is 0; tail marker is clipped at 120-col terminal.
    assert!(!app.wrap_code);
    assert_eq!(app.diff_hscroll, 0);
    let initial = buffer_to_string(&render_buffer(&app, 120, 16));
    assert!(!initial.contains("TAIL_DIFF_MARKER"));
    assert!(!initial.contains("[Col +"));
    assert!(!initial.contains("[Wrap]"));

    // Pan right with `l` and `Right` (step size 4).
    app.handle_key(key(KeyCode::Char('l')));
    assert_eq!(app.diff_hscroll, 4);
    app.handle_key(key(KeyCode::Right));
    assert_eq!(app.diff_hscroll, 8);
    let panned_title = buffer_to_string(&render_buffer(&app, 120, 16));
    assert!(
        panned_title.contains("[Col +8]"),
        "expected [Col +8] in diff pane title:\n{panned_title}"
    );

    // Pan far enough right to reveal TAIL_DIFF_MARKER.
    for _ in 0..8 {
        app.handle_key(key(KeyCode::Char('l')));
    }
    assert_eq!(app.diff_hscroll, 40);
    let panned = buffer_to_string(&render_buffer(&app, 120, 16));
    assert!(
        panned.contains("TAIL_DIFF_MARKER"),
        "expected horizontal scroll to reveal tail marker:\n{panned}"
    );

    // Pan left with `h` and `Left`.
    app.handle_key(key(KeyCode::Char('h')));
    assert_eq!(app.diff_hscroll, 36);
    app.handle_key(key(KeyCode::Left));
    assert_eq!(app.diff_hscroll, 32);

    // Toggle wrap with `W`: indicator changes to [Wrap], tail becomes visible via wrapping,
    // and horizontal pan keys do not change diff_hscroll while wrapped.
    app.handle_key(key(KeyCode::Char('W')));
    assert!(app.wrap_code);
    app.handle_key(key(KeyCode::Char('l')));
    assert_eq!(app.diff_hscroll, 32);
    let wrapped = buffer_to_string(&render_buffer(&app, 120, 16));
    assert!(
        wrapped.contains("[Wrap]"),
        "expected [Wrap] indicator:\n{wrapped}"
    );
    assert!(
        wrapped.contains("TAIL_DIFF_MARKER"),
        "expected wrapped diff line to show tail marker:\n{wrapped}"
    );

    // Turn wrap off, reset with `Home`.
    app.handle_key(key(KeyCode::Char('W')));
    assert!(!app.wrap_code);
    app.handle_key(key(KeyCode::Home));
    assert_eq!(app.diff_hscroll, 0);

    // Pan again, then switch selected diff file -> diff_hscroll resets to 0.
    app.handle_key(key(KeyCode::Char('l')));
    assert_eq!(app.diff_hscroll, 4);
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.diff_selected, 1);
    assert_eq!(app.diff_hscroll, 0);
}

#[test]
fn blame_horizontal_scroll_wrap_toggle_and_file_switch_reset() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Blame;
    app.files = FileListData {
        files: vec!["wide.rs".to_owned(), "other.rs".to_owned()],
        ..FileListData::default()
    };
    app.blame = BlameData {
        revision: "rev1".to_owned(),
        path: "wide.rs".to_owned(),
        lines: vec![BlameLine {
            line_number: 1,
            change_id: "chg12345".to_owned(),
            revision: "rev1".to_owned(),
            timestamp: "now".to_owned(),
            signer: "alice".to_owned(),
            origin_path: Some("wide.rs".to_owned()),
            content: format!("{} BLAME_TAIL_TOKEN", "y".repeat(70)),
            provenance: None,
        }],
    };

    let initial = buffer_to_string(&render_buffer(&app, 120, 16));
    assert!(!initial.contains("BLAME_TAIL_TOKEN"));

    for _ in 0..11 {
        app.handle_key(key(KeyCode::Right));
    }
    assert_eq!(app.blame_hscroll, 44);
    let panned = buffer_to_string(&render_buffer(&app, 120, 16));
    assert!(
        panned.contains("[Col +44]"),
        "expected [Col +44] in blame title:\n{panned}"
    );
    assert!(
        panned.contains("BLAME_TAIL_TOKEN"),
        "expected blame hscroll to reveal tail token:\n{panned}"
    );

    // Toggle wrap with `W`.
    app.handle_key(key(KeyCode::Char('W')));
    assert!(app.wrap_code);
    let wrapped = buffer_to_string(&render_buffer(&app, 120, 16));
    assert!(
        wrapped.contains("[Wrap]"),
        "expected [Wrap] in blame title:\n{wrapped}"
    );
    assert!(wrapped.contains("BLAME_TAIL_TOKEN"));

    // Turn wrap off, Home resets to 0.
    app.handle_key(key(KeyCode::Char('W')));
    app.handle_key(key(KeyCode::Home));
    assert_eq!(app.blame_hscroll, 0);

    // Pan right, switch selected blame file -> blame_hscroll resets to 0.
    app.handle_key(key(KeyCode::Char('l')));
    assert_eq!(app.blame_hscroll, 4);
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.blame_file_selected, 1);
    assert_eq!(app.blame_hscroll, 0);
}

#[test]
fn diff_hunk_jumps_advance_and_clamp_cleanly() {
    // Line indices:
    // 0: diff --ord ...
    // 1: --- ...
    // 2: +++ ...
    // 3: @@ -1,2 +1,2 @@
    // 4: -a
    // 5: +b
    // 6:  ctx
    // 7: @@ -10,2 +10,2 @@
    // 8: -c
    // 9: +d
    // 10: @@ -20,2 +20,2 @@
    // 11: -e
    // 12: +f
    let patch = concat!(
        "diff --ord a/f.rs b/f.rs\n",
        "--- a/f.rs\n",
        "+++ b/f.rs\n",
        "@@ -1,2 +1,2 @@\n",
        "-a\n",
        "+b\n",
        " ctx\n",
        "@@ -10,2 +10,2 @@\n",
        "-c\n",
        "+d\n",
        "@@ -20,2 +20,2 @@\n",
        "-e\n",
        "+f\n",
    );
    let mut app = make_diff_app(vec![make_diff_file("f.rs", patch)]);
    assert_eq!(app.diff_scroll, 0);

    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.diff_scroll, 3);
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.diff_scroll, 7);
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.diff_scroll, 10);
    // Clamps at last hunk.
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.diff_scroll, 10);

    // Jump backwards and clamp at first hunk.
    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.diff_scroll, 7);
    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.diff_scroll, 3);
    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.diff_scroll, 3);
}

#[test]
fn conflict_block_jumps_account_for_metadata_header_and_clamp() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Conflicts;
    app.conflicts = ResolveListData {
        conflicts: vec![ResolveConflict {
            path: "src/main.rs".to_owned(),
            kind: "text".to_owned(),
            origin: Some("merge".to_owned()),
            hunk_count: Some(2),
            modified_on_disk: false,
            multi_sided: false,
            sides: vec![],
        }],
        ..ResolveListData::default()
    };
    // 2 sides => 10 + 2 = 12 metadata header lines before preview line 0.
    // Preview line 1 is `<<<<<<<` => offset 13.
    // Preview line 7 is `%%%%%%%` => offset 19.
    app.conflict_preview = Some(ResolveShowEntry {
        path: "src/main.rs".to_owned(),
        kind: "text".to_owned(),
        origin: Some("merge".to_owned()),
        hunk_count: Some(2),
        modified_on_disk: false,
        multi_sided: false,
        sides: vec![
            ResolveSideSummary {
                role: "ours".to_owned(),
                label: "ours".to_owned(),
                kind: "file".to_owned(),
                detail: Some("change A".to_owned()),
            },
            ResolveSideSummary {
                role: "theirs".to_owned(),
                label: "theirs".to_owned(),
                kind: "file".to_owned(),
                detail: Some("change B".to_owned()),
            },
        ],
        hunks: Vec::new(),
        preview: concat!(
            "fn main() {\n",
            "<<<<<<< Conflict 1\n",
            "    alpha();\n",
            "=======\n",
            "    beta();\n",
            ">>>>>>> Conflict 1 ends\n",
            "    middle();\n",
            "%%%%%%% Diff block 2\n",
            "-   old();\n",
            "+   new();\n",
            ">>>>>>> Conflict 2 ends\n",
            "}\n",
        )
        .to_owned(),
    });

    assert_eq!(app.conflict_scroll, 0);

    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.conflict_scroll, 13);
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.conflict_scroll, 19);
    // Clamps at last block.
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.conflict_scroll, 19);

    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.conflict_scroll, 13);
    // Clamps at first block.
    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.conflict_scroll, 13);
}

#[test]
fn help_modal_documents_new_navigation_and_display_keybindings() {
    let mut app = App::new_offline(dummy_client(), None);
    app.handle_key(key(KeyCode::Char('?')));
    assert!(app.show_help);

    let screen = buffer_to_string(&render_buffer(&app, 120, 34));
    for expected in ["{ / }", "h/l", "Left/Right", "Home", "W (on Diff / Blame)"] {
        assert!(
            screen.contains(expected),
            "expected help modal to document `{expected}`:\n{screen}"
        );
    }
}

#[test]
fn diff_syntax_highlights_context_tokens_and_falls_back_for_unknown_or_long_lines() {
    // Rust file: context line highlights keyword, type, string, number, and comment.
    let rs_patch = concat!(
        "@@ -1,3 +1,3 @@\n",
        " pub fn run(count: usize) -> String { // docs\n",
        "-    let msg = \"old\";\n",
        "+    let msg = \"new\";\n",
        "     let n = 42;\n",
    );
    let app = make_diff_app(vec![make_diff_file("src/engine.rs", rs_patch)]);
    let buf = render_buffer(&app, 140, 20);

    let (_, ctx_y) = find_substring_in_buffer(&buf, "pub fn run").expect("context line");
    let ctx_row = row_text(&buf, ctx_y);
    assert_eq!(buf[(col_of(&ctx_row, "pub"), ctx_y)].fg, Color::Magenta);
    assert_eq!(buf[(col_of(&ctx_row, "usize"), ctx_y)].fg, Color::Blue);
    assert_eq!(buf[(col_of(&ctx_row, "String"), ctx_y)].fg, Color::Blue);
    let comment_col = col_of(&ctx_row, "// docs");
    assert_eq!(buf[(comment_col, ctx_y)].fg, Color::DarkGray);
    assert!(buf[(comment_col, ctx_y)].modifier.contains(Modifier::DIM));

    let (_, num_y) = find_substring_in_buffer(&buf, "let n = 42;").expect("number context line");
    let num_row = row_text(&buf, num_y);
    assert_eq!(buf[(col_of(&num_row, "let"), num_y)].fg, Color::Magenta);
    assert_eq!(buf[(col_of(&num_row, "42"), num_y)].fg, Color::Cyan);

    // Unknown extension (.txt): falls back to plain context and flat red/green diff lines.
    let txt_patch = concat!(
        "@@ -1,2 +1,2 @@\n",
        " fn plain_context() {}\n",
        "-let alpha = 1;\n",
        "+let beta = 2;\n",
    );
    let txt_app = make_diff_app(vec![make_diff_file("notes.txt", txt_patch)]);
    let txt_buf = render_buffer(&txt_app, 120, 16);

    let (_, txt_ctx_y) =
        find_substring_in_buffer(&txt_buf, "fn plain_context").expect("txt context");
    let txt_ctx_row = row_text(&txt_buf, txt_ctx_y);
    assert_eq!(
        txt_buf[(col_of(&txt_ctx_row, "fn"), txt_ctx_y)].fg,
        Color::Reset
    );

    let (_, txt_del_y) =
        find_substring_in_buffer(&txt_buf, "-let alpha = 1;").expect("txt deleted");
    let txt_del_row = row_text(&txt_buf, txt_del_y);
    assert_eq!(
        txt_buf[(col_of(&txt_del_row, "let"), txt_del_y)].fg,
        Color::Red
    );

    let (_, txt_add_y) = find_substring_in_buffer(&txt_buf, "+let beta = 2;").expect("txt added");
    let txt_add_row = row_text(&txt_buf, txt_add_y);
    assert_eq!(
        txt_buf[(col_of(&txt_add_row, "let"), txt_add_y)].fg,
        Color::Green
    );

    // Oversized context line (> 1024 bytes) in a .rs file skips syntax tokenization.
    let pad = "x".repeat(1030);
    let long_ctx_patch = format!("@@ -1,1 +1,1 @@\n let long_var = {pad};\n");
    let long_app = make_diff_app(vec![make_diff_file("src/minified.rs", &long_ctx_patch)]);
    let long_buf = render_buffer(&long_app, 120, 16);
    let (_, long_y) = find_substring_in_buffer(&long_buf, "let long_var").expect("long context");
    let long_row = row_text(&long_buf, long_y);
    assert_eq!(
        long_buf[(col_of(&long_row, "let"), long_y)].fg,
        Color::Reset,
        "context lines exceeding 1024 bytes must fall back to plain unstyled text"
    );
}
