//! Integration tests for syntax highlighting, 2-way split projection,
//! automatic fallbacks, code-view controls, hunk/search alignment, and
//! terminal control-sequence sanitization on `Tab::Conflicts`.

use crossterm::event::KeyCode;
use ratatui::buffer::Buffer;
use ratatui::style::Color;

use crate::common::input::key;
use crate::common::process::dummy_client;
use crate::common::render::{buffer_to_string, render_buffer};
use ord_tui::app::{App, PaneFocus, Tab};
use ord_tui::config::DiffLayout;
use ord_tui::keymap::Action;
use ord_tui::modal::{ActiveModal, PickerAction};
use ord_tui::model::{
    ResolveConflict, ResolveHunkInfo, ResolveListData, ResolveShowEntry, ResolveSideSummary,
};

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

fn type_str(app: &mut App, text: &str) {
    for ch in text.chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
}

fn make_conflict_app(path: &str, preview: &str, multi_sided: bool, hunk_count: usize) -> App {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Conflicts;
    app.focused_pane = PaneFocus::Right;
    let hunks = (1..=hunk_count)
        .map(|i| ResolveHunkInfo {
            index: i,
            kind: "merge".to_owned(),
            start_line: i * 10,
            end_line: i * 10 + 5,
            available_sides: vec!["ours".to_owned(), "theirs".to_owned()],
        })
        .collect();
    app.conflicts = ResolveListData {
        conflicts: vec![ResolveConflict {
            path: path.to_owned(),
            kind: "text".to_owned(),
            origin: Some("merge".to_owned()),
            multi_sided,
            modified_on_disk: true,
            hunk_count: Some(hunk_count),
            sides: Vec::new(),
        }],
        ..ResolveListData::default()
    };
    app.conflict_preview = Some(ResolveShowEntry {
        path: path.to_owned(),
        kind: "text".to_owned(),
        origin: Some("merge".to_owned()),
        multi_sided,
        modified_on_disk: true,
        hunk_count: Some(hunk_count),
        sides: vec![
            ResolveSideSummary {
                role: "add".to_owned(),
                label: "ours".to_owned(),
                kind: "file".to_owned(),
                detail: Some("100 bytes".to_owned()),
            },
            ResolveSideSummary {
                role: "add".to_owned(),
                label: "theirs".to_owned(),
                kind: "file".to_owned(),
                detail: Some("120 bytes".to_owned()),
            },
        ],
        hunks,
        preview: preview.to_owned(),
    });
    app
}

#[test]
fn conflict_preview_highlights_rust_syntax_in_unified_and_split_modes() {
    let preview = concat!(
        "fn compute() -> usize {\n",
        "<<<<<<< ours\n",
        "    let value = 42;\n",
        "||||||| base\n",
        "    let value = 0;\n",
        "=======\n",
        "    let value = 99;\n",
        ">>>>>>> theirs\n",
        "    value\n",
        "}\n",
    );
    let mut app = make_conflict_app("src/lib.rs", preview, false, 1);

    // Unified mode highlights Rust keywords (`fn`, `let`) and numbers (`42`, `99`).
    let unified_buf = render_buffer(&app, 140, 32);
    let unified_screen = buffer_to_string(&unified_buf);
    assert!(
        unified_screen.contains("Conflict Preview"),
        "expected Conflict Preview title:\n{unified_screen}"
    );
    assert!(
        unified_screen.contains("> <<<<<<< ours"),
        "expected active conflict marker:\n{unified_screen}"
    );
    let (fn_x, fn_y) = find_substring_in_buffer(&unified_buf, "fn compute").expect("fn keyword");
    assert_eq!(
        unified_buf[(fn_x, fn_y)].fg,
        Color::Magenta,
        "expected `fn` highlighted as Rust keyword in unified mode"
    );
    let (let_x, let_y) = find_substring_in_buffer(&unified_buf, "let value = 42").expect("let");
    assert_eq!(
        unified_buf[(let_x, let_y)].fg,
        Color::Magenta,
        "expected `let` highlighted as Rust keyword in unified mode"
    );
    let num_x = col_of(&row_text(&unified_buf, let_y), "42");
    assert_eq!(
        unified_buf[(num_x, let_y)].fg,
        app.theme.info,
        "expected `42` highlighted as number in unified mode"
    );

    // Toggle to 2-way split mode with `v`.
    app.handle_key(key(KeyCode::Char('v')));
    assert_eq!(app.diff_layout, DiffLayout::SideBySide);
    let split_buf = render_buffer(&app, 140, 32);
    let split_screen = buffer_to_string(&split_buf);
    assert!(
        split_screen.contains("Conflict Preview [Split]"),
        "expected split badge in title:\n{split_screen}"
    );

    // Both sides appear on the same visual row separated by ` │ `, with syntax highlighting intact.
    let (_, pair_y) = find_substring_in_buffer(&split_buf, "let value = 42").expect("left side");
    let pair_row = row_text(&split_buf, pair_y);
    assert!(
        pair_row.contains(" │ ") && pair_row.contains("let value = 99"),
        "expected paired left/right conflict sides on same row:\n{pair_row}"
    );
    let left_let_col = col_of(&pair_row, "let value = 42");
    assert_eq!(split_buf[(left_let_col, pair_y)].fg, Color::Magenta);
    let right_let_col = col_of(&pair_row, "let value = 99");
    assert_eq!(split_buf[(right_let_col, pair_y)].fg, Color::Magenta);
    assert!(
        split_screen.contains("||||||| base") && split_screen.contains("let value = 0;"),
        "expected diff3 base section preserved in split mode:\n{split_screen}"
    );
}

#[test]
fn ordinality_diff_style_conflict_blocks_align_in_two_way_split_mode() {
    let preview = concat!(
        "%%%%%%% Diff block 1\n",
        "-let old_one = 1;\n",
        "+let new_one = 2;\n",
        " let shared = 3;\n",
        ">>>>>>> End 1\n",
        "%%%%%%% Diff block 2\n",
        "------- side 1\n",
        "let left_only = \"a\";\n",
        "+++++++ side 2\n",
        "let right_only = \"b\";\n",
        ">>>>>>> End 2\n",
    );
    let mut app = make_conflict_app("src/diff_style.rs", preview, false, 2);
    app.handle_key(key(KeyCode::Char('v')));
    assert_eq!(app.diff_layout, DiffLayout::SideBySide);

    let buf = render_buffer(&app, 140, 36);
    let screen = buffer_to_string(&buf);
    assert!(
        screen.contains("Conflict Preview [Split]"),
        "expected split mode for Ordinality diff-style blocks:\n{screen}"
    );

    let (_, row1_y) = find_substring_in_buffer(&buf, "old_one").expect("old_one");
    let row1 = row_text(&buf, row1_y);
    assert!(
        row1.contains(" │ ") && row1.contains("new_one"),
        "expected inline diff -/+ aligned side by side:\n{row1}"
    );

    let (_, row2_y) = find_substring_in_buffer(&buf, "left_only").expect("left_only");
    let row2 = row_text(&buf, row2_y);
    assert!(
        row2.contains(" │ ") && row2.contains("right_only"),
        "expected -------/+++++++ sections aligned side by side:\n{row2}"
    );
}

#[test]
fn narrow_multi_sided_and_malformed_conflicts_fall_back_to_unified_with_title_badge() {
    let valid_preview = "<<<<<<< ours\nlet a = 1;\n=======\nlet b = 2;\n>>>>>>> theirs\n";
    let mut app = make_conflict_app("src/fallback.rs", valid_preview, false, 1);
    app.handle_key(key(KeyCode::Char('v')));
    assert_eq!(app.diff_layout, DiffLayout::SideBySide);

    // 1. Narrow terminal: width 80 => right pane 52% = 42 cols => 40 inner cols (< 60).
    let narrow_buf = render_buffer(&app, 80, 26);
    let narrow_screen = buffer_to_string(&narrow_buf);
    assert_eq!(
        app.diff_layout,
        DiffLayout::SideBySide,
        "narrow fallback must preserve user's SideBySide preference"
    );
    assert!(
        narrow_screen.contains("Conflict Preview [Narrow]"),
        "expected [Narrow] fallback badge:\n{narrow_screen}"
    );
    let (_, narrow_y) = find_substring_in_buffer(&narrow_buf, "let a = 1;").expect("unified line");
    assert!(
        !row_text(&narrow_buf, narrow_y).contains(" │ "),
        "narrow fallback must render unified single-column preview:\n{narrow_screen}"
    );

    // Widening to 140 cols resumes 2-way split automatically.
    let wide_screen = buffer_to_string(&render_buffer(&app, 140, 26));
    assert!(
        wide_screen.contains("Conflict Preview [Split]"),
        "expected split mode to resume at wide width:\n{wide_screen}"
    );

    // 2. Multi-sided conflict falls back even at 140 cols.
    let mut multi_app = make_conflict_app("src/multi.rs", valid_preview, true, 1);
    multi_app.diff_layout = DiffLayout::SideBySide;
    let multi_buf = render_buffer(&multi_app, 140, 26);
    let multi_screen = buffer_to_string(&multi_buf);
    assert!(
        multi_screen.contains("Conflict Preview [Multi-sided]"),
        "expected [Multi-sided] fallback badge:\n{multi_screen}"
    );
    let (_, multi_y) = find_substring_in_buffer(&multi_buf, "let a = 1;").expect("unified line");
    assert!(
        !row_text(&multi_buf, multi_y).contains(" │ "),
        "multi-sided fallback must render unified single-column preview:\n{multi_screen}"
    );

    // 3. Malformed / unclosed markers fall back cleanly without panicking.
    let malformed_preview = "<<<<<<< ours\nlet broken = 1;\n";
    let mut malformed_app = make_conflict_app("src/malformed.rs", malformed_preview, false, 1);
    malformed_app.diff_layout = DiffLayout::SideBySide;
    let malformed_screen = buffer_to_string(&render_buffer(&malformed_app, 140, 26));
    assert!(
        malformed_screen.contains("Conflict Preview [Fallback]"),
        "expected [Fallback] badge for malformed conflict markers:\n{malformed_screen}"
    );
}

#[test]
fn keymap_keeps_h_for_hunk_resolve_while_enabling_pan_wrap_and_layout_controls() {
    let long_a = format!("let left_val = \"{}\";", "L".repeat(80));
    let long_b = format!("let right_val = \"{}\";", "R".repeat(80));
    let preview = format!("<<<<<<< ours\n{long_a}\n=======\n{long_b}\n>>>>>>> theirs\n");
    let mut app = make_conflict_app("src/keys.rs", &preview, false, 1);

    // Keymap priority check: `h` resolves to ConflictResolveHunk, `Left` to ScrollLeft, `l`/`Right` to ScrollRight.
    assert_eq!(
        app.keymap.resolve(key(KeyCode::Char('h')), Tab::Conflicts),
        Some(Action::ConflictResolveHunk)
    );
    assert_eq!(
        app.keymap.resolve(key(KeyCode::Left), Tab::Conflicts),
        Some(Action::ScrollLeft)
    );
    assert_eq!(
        app.keymap.resolve(key(KeyCode::Char('l')), Tab::Conflicts),
        Some(Action::ScrollRight)
    );
    assert_eq!(
        app.keymap.resolve(key(KeyCode::Right), Tab::Conflicts),
        Some(Action::ScrollRight)
    );
    assert_eq!(
        app.keymap.resolve(key(KeyCode::Home), Tab::Conflicts),
        Some(Action::ResetHScroll)
    );
    assert_eq!(
        app.keymap.resolve(key(KeyCode::Char('W')), Tab::Conflicts),
        Some(Action::ToggleWrap)
    );
    assert_eq!(
        app.keymap.resolve(key(KeyCode::Char('v')), Tab::Conflicts),
        Some(Action::ToggleDiffLayout)
    );

    // Horizontal pan with `l`, `Right`, `Left`, `Home`.
    app.handle_key(key(KeyCode::Char('l')));
    app.handle_key(key(KeyCode::Right));
    assert_eq!(app.conflict_hscroll, 8);
    let panned_screen = buffer_to_string(&render_buffer(&app, 140, 26));
    assert!(
        panned_screen.contains("[Col +8]"),
        "expected [Col +8] indicator:\n{panned_screen}"
    );
    app.handle_key(key(KeyCode::Left));
    assert_eq!(app.conflict_hscroll, 4);
    app.handle_key(key(KeyCode::Home));
    assert_eq!(app.conflict_hscroll, 0);

    // Wrap toggle with `W`.
    app.handle_key(key(KeyCode::Char('W')));
    assert!(app.wrap_code);
    let wrapped_screen = buffer_to_string(&render_buffer(&app, 140, 26));
    assert!(
        wrapped_screen.contains("[Wrap]"),
        "expected [Wrap] indicator:\n{wrapped_screen}"
    );
    app.handle_key(key(KeyCode::Char('W')));
    assert!(!app.wrap_code);

    // `h` still opens the per-hunk resolve picker.
    app.handle_key(key(KeyCode::Char('h')));
    match &app.modal {
        Some(ActiveModal::Picker(picker)) => {
            assert_eq!(
                picker.action,
                PickerAction::ResolveTakeSide {
                    path: "src/keys.rs".to_owned(),
                    hunk: Some(1),
                }
            );
        }
        other => panic!("expected ConflictResolveHunk picker on `h`, got {other:?}"),
    }
}

#[test]
fn hunk_jumps_and_in_pane_search_stay_aligned_across_unwrapped_wrapped_and_split_modes() {
    let filler = "let filler_token = \"padding_segment_value\"; ".repeat(5);
    let preview = format!(
        "fn top() {{\n{filler}\n<<<<<<< Hunk One\nlet needle_one = 1;\n=======\nlet needle_one = 2;\n>>>>>>> End One\n{filler}\n<<<<<<< Hunk Two\nlet needle_two = 3;\n=======\nlet needle_two = 4;\n>>>>>>> End Two\n}}\n"
    );
    let mut app = make_conflict_app("src/align.rs", &preview, false, 2);

    // 1. Unwrapped unified mode: hunk jump `n` lands on Hunk Two.
    let _ = render_buffer(&app, 130, 16);
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.conflict_hunk_selected, 1);
    let screen_unwrapped = buffer_to_string(&render_buffer(&app, 130, 16));
    assert!(
        screen_unwrapped.contains("> <<<<<<< Hunk Two"),
        "expected Hunk Two visible after `n` in unwrapped unified mode:\n{screen_unwrapped}"
    );

    // 2. Toggle wrap (`W`): vertical scroll resyncs to keep Hunk Two visible.
    app.handle_key(key(KeyCode::Char('W')));
    assert!(app.wrap_code);
    let screen_wrapped = buffer_to_string(&render_buffer(&app, 130, 16));
    assert!(
        screen_wrapped.contains("> <<<<<<< Hunk Two"),
        "expected Hunk Two visible after toggling wrap:\n{screen_wrapped}"
    );

    // 3. Toggle split (`v`): vertical scroll resyncs and `{` / `}` jump accurately.
    app.handle_key(key(KeyCode::Char('v')));
    assert_eq!(app.diff_layout, DiffLayout::SideBySide);
    let screen_split_h2 = buffer_to_string(&render_buffer(&app, 130, 16));
    assert!(
        screen_split_h2.contains("> <<<<<<< Hunk Two"),
        "expected Hunk Two visible after toggling split:\n{screen_split_h2}"
    );
    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.conflict_hunk_selected, 0);
    let screen_split_h1 = buffer_to_string(&render_buffer(&app, 130, 16));
    assert!(
        screen_split_h1.contains("> <<<<<<< Hunk One"),
        "expected Hunk One visible after `{{` in split mode:\n{screen_split_h1}"
    );

    // 4. In-pane search (`/needle_two`) finds match and scrolls it into view in split mode.
    app.handle_key(key(KeyCode::Char('/')));
    type_str(&mut app, "needle_two");
    app.handle_key(key(KeyCode::Enter));
    assert!(
        !app.pane_search(Tab::Conflicts).matches.is_empty(),
        "expected in-pane search matches in split mode"
    );
    let search_screen = buffer_to_string(&render_buffer(&app, 130, 16));
    assert!(
        search_screen.contains("needle_two"),
        "expected search target scrolled into view in split mode:\n{search_screen}"
    );
}

#[test]
fn conflict_preview_sanitizes_control_sequences_and_handles_oversized_lines() {
    let huge_line = format!("let huge = \"{}\";", "x".repeat(1500));
    let preview = format!(
        "<<<<<<< ours \x1b[31mRED\x1b[0m\nlet safe = \"ok\x1b]0;title\x07\u{202e}\";\n{huge_line}\n=======\nlet right = \"clean\x00\x1b[2J\";\n>>>>>>> theirs\n"
    );
    let mut app = make_conflict_app("src/\x1b[31mevil.rs", &preview, false, 1);

    for layout in [DiffLayout::Unified, DiffLayout::SideBySide] {
        app.diff_layout = layout;
        let screen = buffer_to_string(&render_buffer(&app, 140, 28));
        assert!(
            !screen.contains('\x1b'),
            "raw ESC control sequence leaked in {layout:?}:\n{screen}"
        );
        assert!(
            !screen.contains('\x07') && !screen.contains('\x00') && !screen.contains('\u{202e}'),
            "raw control/bidi character leaked in {layout:?}:\n{screen}"
        );
    }
}
