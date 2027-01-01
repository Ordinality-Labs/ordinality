//! Tests for focus-aware in-pane search across code and detail panes.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::Modifier;
use ratatui::Terminal;

use ord_tui::app::{App, PaneFocus, Tab};
use ord_tui::client::OrdClient;
use ord_tui::modal::{ActiveModal, PickerAction, PromptAction};
use ord_tui::model::{
    BlameData, BlameLine, DiffData, DiffFile, DiffSummary, FileListData, LogData, LogRevision,
    ResolveConflict, ResolveHunkInfo, ResolveListData, ResolveShowEntry, StatusChange, StatusData,
};
use ord_tui::ui;

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord-nonexistent-for-unit-test"),
        PathBuf::from("/tmp/ord-tui-pane-search"),
        "5s".to_owned(),
    )
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn type_str(app: &mut App, text: &str) {
    for ch in text.chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
}

fn render_buffer(app: &App, width: u16, height: u16) -> Buffer {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    terminal.backend().buffer().clone()
}

fn row_text(buf: &Buffer, y: u16) -> String {
    (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect()
}

fn buffer_to_string(buf: &Buffer) -> String {
    (0..buf.area.height)
        .map(|y| row_text(buf, y))
        .collect::<Vec<_>>()
        .join("\n")
}

fn find_all_substrings_in_buffer(buf: &Buffer, needle: &str) -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    for y in 0..buf.area.height {
        let row = row_text(buf, y);
        let mut start = 0;
        while let Some(rel) = row[start..].find(needle) {
            let byte_col = start + rel;
            let cell_col = row[..byte_col].chars().count() as u16;
            out.push((cell_col, y));
            start = byte_col + needle.len();
        }
    }
    out
}

fn make_diff_file(path: &str, patch: &str) -> DiffFile {
    DiffFile {
        path: path.to_owned(),
        old_path: None,
        change: "modified".to_owned(),
        binary: false,
        insertions: Some(2),
        deletions: Some(1),
        patch: Some(patch.to_owned()),
    }
}

fn make_diff_app(files: Vec<DiffFile>) -> App {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Diff;
    app.diff = DiffData {
        summary: DiffSummary {
            files: files.len() as u64,
            insertions: 2,
            deletions: 1,
        },
        files,
        ..DiffData::default()
    };
    app
}

#[test]
fn slash_routing_is_focus_aware_and_preserves_f_and_log_revset() {
    let patch = "@@ -1,2 +1,2 @@\n-fn alpha() {}\n+fn beta() {}\n";
    let mut app = make_diff_app(vec![
        make_diff_file("src/a.rs", patch),
        make_diff_file("src/b.rs", patch),
    ]);

    // Left pane `/` opens list filter and keeps focus left.
    assert_eq!(app.focused_pane, PaneFocus::Left);
    app.handle_key(key(KeyCode::Char('/')));
    assert!(app.filter_editing);
    assert!(!app.pane_search_editing());
    assert_eq!(app.focused_pane, PaneFocus::Left);
    app.handle_key(key(KeyCode::Esc));

    // Switch to right pane: `/` opens inline SEARCH prompt without moving focus left.
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Right);
    app.handle_key(key(KeyCode::Char('/')));
    assert!(app.pane_search_editing());
    assert!(!app.filter_editing);
    assert_eq!(app.focused_pane, PaneFocus::Right);

    type_str(&mut app, "alpha");
    let buf = render_buffer(&app, 120, 24);
    let screen = buffer_to_string(&buf);
    assert!(
        screen.contains("SEARCH: /alpha_"),
        "expected SEARCH footer prompt, got:\n{screen}"
    );
    assert!(
        screen.contains("/alpha [1/1]"),
        "expected [1/1] counter in pane title, got:\n{screen}"
    );
    app.handle_key(key(KeyCode::Enter));
    assert!(!app.pane_search_editing());
    assert_eq!(app.pane_search(Tab::Diff).query, "alpha");

    // Pressing `f` from right pane focuses left list filter WITHOUT clearing active pane search.
    app.handle_key(key(KeyCode::Char('f')));
    assert!(app.filter_editing);
    assert_eq!(app.focused_pane, PaneFocus::Left);
    assert_eq!(app.pane_search(Tab::Diff).query, "alpha");
    type_str(&mut app, "a.rs");
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.filter_for(Tab::Diff), "a.rs");
    assert_eq!(app.pane_search(Tab::Diff).query, "alpha");

    // On Tab::Log, `/` on Left opens LogRevset modal, while `/` on Right opens in-pane search.
    app.select_tab(Tab::Log);
    app.log = LogData {
        revisions: vec![LogRevision {
            change_id: "chg11111".to_owned(),
            revision: "rev11111".to_owned(),
            parents: Vec::new(),
            effective_parents: Vec::new(),
            time: 0,
            description: "Fix parser token handling".to_owned(),
            signer: "alice".to_owned(),
            timestamp: "2026-01-01T00:00:00Z".to_owned(),
            agent_run: None,
            tag: None,
            working_copy: true,
            has_conflict: false,
            branches: Vec::new(),
            remotes: Vec::new(),
            tags: Vec::new(),
        }],
        ..LogData::default()
    };
    app.handle_key(key(KeyCode::Char('/')));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::TextPrompt(ref p)) if p.action == PromptAction::LogRevset
    ));
    app.handle_key(key(KeyCode::Esc));
    assert!(app.modal.is_none());

    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Right);
    app.handle_key(key(KeyCode::Char('/')));
    assert!(app.modal.is_none());
    assert!(app.pane_search_editing());
    type_str(&mut app, "parser");
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.pane_search(Tab::Log).matches.len(), 1);
}

#[test]
fn conflicts_n_and_shift_n_precedence_and_other_tab_preservation() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Conflicts;
    app.conflicts = ResolveListData {
        conflicts: vec![ResolveConflict {
            path: "conflict.rs".to_owned(),
            kind: "text".to_owned(),
            origin: None,
            multi_sided: false,
            modified_on_disk: false,
            hunk_count: Some(2),
            sides: Vec::new(),
        }],
        ..ResolveListData::default()
    };
    app.conflict_preview = Some(ResolveShowEntry {
        path: "conflict.rs".to_owned(),
        kind: "text".to_owned(),
        origin: None,
        multi_sided: false,
        modified_on_disk: false,
        hunk_count: Some(2),
        hunks: vec![
            ResolveHunkInfo {
                index: 1,
                kind: "merge".to_owned(),
                start_line: 1,
                end_line: 5,
                available_sides: vec!["ours".to_owned(), "theirs".to_owned()],
            },
            ResolveHunkInfo {
                index: 2,
                kind: "merge".to_owned(),
                start_line: 10,
                end_line: 14,
                available_sides: vec!["ours".to_owned(), "theirs".to_owned()],
            },
        ],
        sides: vec![],
        preview: "<<<<<<< ours\nlet target = 1;\n=======\nlet target = 2;\n>>>>>>> theirs\n"
            .to_owned(),
    });

    // Focus right pane with NO search active: n/N still step conflict hunks.
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Right);
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.conflict_hunk_selected, 1);
    app.handle_key(key(KeyCode::Char('N')));
    assert_eq!(app.conflict_hunk_selected, 0);

    // Start in-pane search for "target" (2 matches in preview).
    app.handle_key(key(KeyCode::Char('/')));
    type_str(&mut app, "target");
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.pane_search(Tab::Conflicts).matches.len(), 2);
    assert_eq!(app.pane_search(Tab::Conflicts).active_match, 0);

    // With search active on Right, n/N cycle matches without moving conflict_hunk_selected.
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.pane_search(Tab::Conflicts).active_match, 1);
    assert_eq!(app.conflict_hunk_selected, 0);
    app.handle_key(key(KeyCode::Char('n'))); // wrap around to 0
    assert_eq!(app.pane_search(Tab::Conflicts).active_match, 0);
    app.handle_key(key(KeyCode::Char('N'))); // wrap backward to 1
    assert_eq!(app.pane_search(Tab::Conflicts).active_match, 1);
    assert_eq!(app.conflict_hunk_selected, 0);

    // Focus Left while search remains active: n/N revert to conflict hunks.
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Left);
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.conflict_hunk_selected, 1);
    assert_eq!(app.pane_search(Tab::Conflicts).active_match, 1);

    // Focus Right and clear search with Esc: n/N immediately resume conflict hunk stepping.
    app.handle_key(key(KeyCode::Tab));
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.has_active_pane_search());
    app.handle_key(key(KeyCode::Char('N')));
    assert_eq!(app.conflict_hunk_selected, 0);

    // Verify Tab::Status preserves `n` (BranchCreate) when search is inactive on Right.
    app.select_tab(Tab::Status);
    app.handle_key(key(KeyCode::Tab));
    app.handle_key(key(KeyCode::Char('n')));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::TextPrompt(ref p)) if matches!(p.action, PromptAction::BranchCreate { .. })
    ));
    app.handle_key(key(KeyCode::Esc));

    // Verify Tab::PullRequests preserves `N` (PrCreateMode) when search is inactive on Right.
    app.select_tab(Tab::PullRequests);
    app.handle_key(key(KeyCode::Tab));
    app.handle_key(key(KeyCode::Char('N')));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if p.action == PickerAction::PrCreateMode
    ));
}

#[test]
fn highlighting_sanitized_lines_distinguishes_active_vs_inactive_and_neutralizes_controls() {
    let patch = concat!(
        "@@ -1,3 +1,3 @@\n",
        " fn \x1b[31mneedle\x1b[0m() {}\n",
        "-\tlet x = \u{202e}NEEDLE_two;\n",
        "+    let y = Needle_three;\n",
    );
    let mut app = make_diff_app(vec![make_diff_file("src/san.rs", patch)]);
    app.handle_key(key(KeyCode::Tab));
    app.handle_key(key(KeyCode::Char('/')));
    type_str(&mut app, "needle");
    app.handle_key(key(KeyCode::Enter));

    assert_eq!(app.pane_search(Tab::Diff).matches.len(), 3);
    assert_eq!(app.pane_search(Tab::Diff).active_match, 0);

    let buf = render_buffer(&app, 120, 20);
    let screen = buffer_to_string(&buf);

    // Control characters and bidi overrides must be neutralized, never raw.
    assert!(!screen.contains('\x1b'));
    assert!(!screen.contains('\u{202e}'));
    assert!(screen.contains("\\x1b[31m"));
    assert!(screen.contains("\\xe2\\x80\\xae"));
    assert!(screen.contains("/needle [1/3]"));

    // First match ("needle") has active highlight style; second ("NEEDLE") has inactive style.
    let active_pos = find_all_substrings_in_buffer(&buf, "needle")
        .into_iter()
        .find(|&(_, y)| y > 3) // skip header/title row
        .expect("active match in code pane");
    let inactive_pos = find_all_substrings_in_buffer(&buf, "NEEDLE")
        .into_iter()
        .find(|&(_, y)| y > 3)
        .expect("inactive match in code pane");

    let active_cell = &buf[active_pos];
    let inactive_cell = &buf[inactive_pos];
    assert_eq!(active_cell.bg, app.theme.search_active_bg);
    assert_eq!(active_cell.fg, app.theme.search_active_fg);
    assert!(active_cell.modifier.contains(Modifier::BOLD));

    assert_eq!(inactive_cell.bg, app.theme.search_match_bg);
    assert_eq!(inactive_cell.fg, app.theme.search_match_fg);
    assert!(inactive_cell.modifier.contains(Modifier::UNDERLINED));
    assert_ne!(active_cell.bg, inactive_cell.bg);

    // Unmatched query displays [0/0] in pane title.
    app.handle_key(key(KeyCode::Char('/')));
    type_str(&mut app, "_missing");
    app.handle_key(key(KeyCode::Enter));
    let buf_unmatched = render_buffer(&app, 120, 20);
    assert!(buffer_to_string(&buf_unmatched).contains("[0/0]"));
}

#[test]
fn match_jumps_clamp_vertical_and_horizontal_scroll_in_unwrapped_and_wrapped_modes() {
    let mut patch = String::from("@@ -1,65 +1,65 @@\n");
    for idx in 0..65 {
        if idx == 1 {
            patch.push_str(" let first = TARGET_HIT;\n");
        } else if idx == 35 {
            patch.push_str(&format!(" {}TARGET_HIT\n", "x".repeat(110)));
        } else if idx == 62 {
            patch.push_str(" let last = TARGET_HIT;\n");
        } else {
            patch.push_str(&format!(" // filler line {idx}\n"));
        }
    }

    let mut app = make_diff_app(vec![make_diff_file("src/scroll.rs", &patch)]);
    // Draw once so viewport_height and right_pane width are populated.
    let _ = render_buffer(&app, 100, 20);
    let viewport = usize::from(app.viewport_height.get());
    assert!(viewport < 20);

    app.handle_key(key(KeyCode::Tab));
    app.handle_key(key(KeyCode::Char('/')));
    type_str(&mut app, "target_hit");
    app.handle_key(key(KeyCode::Enter));

    assert_eq!(app.pane_search(Tab::Diff).matches.len(), 3);
    assert_eq!(app.pane_search(Tab::Diff).active_match, 0);
    assert_eq!(app.diff_scroll, 0);
    assert_eq!(app.diff_hscroll, 0);

    // Jump to match 2 (line 36, column > 110) with wrap_code = false.
    app.handle_key(key(KeyCode::Char('n')));
    let m1 = app.pane_search(Tab::Diff).current_match().unwrap();
    assert_eq!(app.pane_search(Tab::Diff).active_match, 1);
    assert!(usize::from(app.diff_scroll) <= m1.line);
    assert!(m1.line < usize::from(app.diff_scroll) + viewport);
    assert!(
        app.diff_hscroll > 0,
        "expected horizontal scroll to advance for off-screen column {}",
        m1.col
    );

    // Jump to match 3 near bottom (line 63): vertical scroll clamped, horizontal resets to 0.
    app.handle_key(key(KeyCode::Char('n')));
    let m2 = app.pane_search(Tab::Diff).current_match().unwrap();
    let max_scroll = patch.lines().count().saturating_sub(viewport) as u16;
    assert_eq!(app.pane_search(Tab::Diff).active_match, 2);
    assert!(app.diff_scroll <= max_scroll);
    assert!(usize::from(app.diff_scroll) <= m2.line);
    assert!(m2.line < usize::from(app.diff_scroll) + viewport);
    assert_eq!(app.diff_hscroll, 0);

    // Wrap around back to match 1 (near top).
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.pane_search(Tab::Diff).active_match, 0);
    assert_eq!(app.diff_scroll, 0);

    // Enable wrap_code (`W`) and jump to the long line match: hscroll must stay 0.
    app.handle_key(key(KeyCode::Char('W')));
    assert!(app.wrap_code);
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.pane_search(Tab::Diff).active_match, 1);
    assert_eq!(app.diff_hscroll, 0);
    assert!(usize::from(app.diff_scroll) <= m1.line);
    assert!(m1.line < usize::from(app.diff_scroll) + viewport);
}

#[test]
fn esc_clears_pane_search_before_list_filter_and_recomputes_on_selection_change() {
    let patch_a = "@@ -1,2 +1,2 @@\n fn shared() {}\n fn shared() {}\n";
    let patch_b = "@@ -1,1 +1,1 @@\n fn shared() {}\n";
    let mut app = make_diff_app(vec![
        make_diff_file("src/alpha.rs", patch_a),
        make_diff_file("src/beta.rs", patch_b),
    ]);

    // Set a left-pane list filter first.
    app.handle_key(key(KeyCode::Char('f')));
    type_str(&mut app, "src/");
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.filter_for(Tab::Diff), "src/");

    // Focus right pane, search for "shared", advance to match 2/2.
    app.handle_key(key(KeyCode::Tab));
    app.handle_key(key(KeyCode::Char('/')));
    type_str(&mut app, "shared");
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.pane_search(Tab::Diff).matches.len(), 2);
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.pane_search(Tab::Diff).active_match, 1);

    // Switch to left pane and select second file: active_match resets to 0 and matches recompute to 1.
    app.handle_key(key(KeyCode::Tab));
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.diff_selected, 1);
    assert_eq!(app.pane_search(Tab::Diff).active_match, 0);
    assert_eq!(app.pane_search(Tab::Diff).matches.len(), 1);

    // First Esc clears pane search while preserving left-pane list filter.
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.has_active_pane_search());
    assert_eq!(app.filter_for(Tab::Diff), "src/");

    // Second Esc clears left-pane list filter.
    app.handle_key(key(KeyCode::Esc));
    assert!(app.filter_for(Tab::Diff).is_empty());
}

#[test]
fn blame_and_detail_panes_support_search_highlighting_and_help_hints() {
    // 1. Blame pane search (render_code_pane).
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Blame;
    app.files = FileListData {
        files: vec!["src/main.rs".to_owned()],
        ..FileListData::default()
    };
    app.blame = BlameData {
        path: "src/main.rs".to_owned(),
        lines: vec![
            BlameLine {
                line_number: 1,
                change_id: "chg123456".to_owned(),
                revision: "rev123456".to_owned(),
                timestamp: String::new(),
                signer: "alice".to_owned(),
                provenance: None,
                origin_path: None,
                content: "fn compute_hash() {}".to_owned(),
            },
            BlameLine {
                line_number: 2,
                change_id: "chg123456".to_owned(),
                revision: "rev123456".to_owned(),
                timestamp: String::new(),
                signer: "bob".to_owned(),
                provenance: None,
                origin_path: None,
                content: "let h = compute_hash();".to_owned(),
            },
        ],
        ..BlameData::default()
    };
    app.handle_key(key(KeyCode::Tab));
    app.handle_key(key(KeyCode::Char('/')));
    type_str(&mut app, "compute_hash");
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.pane_search(Tab::Blame).matches.len(), 2);
    let blame_buf = render_buffer(&app, 120, 20);
    let blame_screen = buffer_to_string(&blame_buf);
    assert!(blame_screen.contains("/compute_hash [1/2]"));
    assert!(blame_screen.contains("n/N: Next/Prev match"));

    // 2. Detail pane search on Tab::Status (render_detail_paragraph), including cross-span match.
    app.select_tab(Tab::Status);
    app.status = StatusData {
        working_copy: "wc998877".to_owned(),
        parent: Some("parent00".to_owned()),
        changes: vec![StatusChange {
            path: "README.md".to_owned(),
            kind: "modified".to_owned(),
            line_endings: None,
        }],
        ..StatusData::default()
    };
    app.handle_key(key(KeyCode::Tab));
    app.handle_key(key(KeyCode::Char('/')));
    type_str(&mut app, "id: wc99");
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.pane_search(Tab::Status).matches.len(), 1);
    let status_buf = render_buffer(&app, 120, 20);
    assert!(buffer_to_string(&status_buf).contains("/id: wc99 [1/1]"));

    // 3. Help overlay documents `/` and `n`/`N` for right-pane search.
    let help = app.keymap.help_entries().join("\n");
    assert!(help.contains("/ / n / N"));
    assert!(help.contains("Right pane search / next / prev"));
}
