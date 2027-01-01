//! Integration tests for dual line-number gutters, toggleable side-by-side diff
//! rendering, narrow-terminal fallback, synchronized horizontal panning, per-column
//! cell wrapping, hunk navigation/selection parity, in-pane search (including
//! multibyte UTF-8), sanitization, and `[diff]` TOML configuration.

use crossterm::event::KeyCode;
use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier};

use crate::common::input::key;
use crate::common::process::dummy_client;
use crate::common::render::{buffer_to_string, render_buffer};
use ord_tui::app::{App, PaneFocus, Tab};
use ord_tui::config::{parse_config_str, DiffLayout};
use ord_tui::keymap::Action;
use ord_tui::model::{DiffData, DiffFile, DiffSummary};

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

fn make_diff_file(path: &str, patch: &str) -> DiffFile {
    DiffFile {
        path: path.to_owned(),
        old_path: None,
        change: "modified".to_owned(),
        binary: false,
        insertions: Some(2),
        deletions: Some(2),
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
            deletions: 2,
        },
        files,
        ..DiffData::default()
    };
    app
}

#[test]
fn unified_mode_renders_aligned_dual_line_numbers_and_omits_headers_and_markers() {
    let patch = concat!(
        "diff --ord a/src/lib.rs b/src/lib.rs\n",
        "--- a/src/lib.rs\n",
        "+++ b/src/lib.rs\n",
        "@@ -10,4 +20,4 @@\n",
        " fn start() {\n",
        "-    let old_val = 1;\n",
        "+    let new_val = 2;\n",
        " }\n",
        "\\ No newline at end of file\n",
    );
    let app = make_diff_app(vec![make_diff_file("src/lib.rs", patch)]);
    let buf = render_buffer(&app, 120, 20);
    let screen = buffer_to_string(&buf);

    // Context lines show both old and new line numbers right-aligned.
    assert!(
        screen.contains("  10   20:  fn start() {"),
        "expected aligned context line numbers:\n{screen}"
    );
    assert!(
        screen.contains("  12   22:  }"),
        "expected aligned closing context line numbers:\n{screen}"
    );

    // Deleted line shows old line number only; added line shows new line number only.
    assert!(
        screen.contains("  11     : -    let old_val = 1;"),
        "expected old-only deleted line number:\n{screen}"
    );
    assert!(
        screen.contains("       21: +    let new_val = 2;"),
        "expected new-only added line number:\n{screen}"
    );

    // File headers and no-newline markers must NOT have line-number gutters.
    let (_, hdr_y) = find_substring_in_buffer(&buf, "--- a/src/lib.rs").expect("file header");
    assert!(
        !row_text(&buf, hdr_y).contains("   1"),
        "file header should not carry line numbers"
    );
    let (_, nl_y) =
        find_substring_in_buffer(&buf, "\\ No newline at end of file").expect("no-newline marker");
    assert!(
        !row_text(&buf, nl_y).contains("12") && !row_text(&buf, nl_y).contains("22"),
        "no-newline marker should not carry line numbers"
    );
}

#[test]
fn toggle_diff_layout_renders_side_by_side_with_syntax_and_intraline_emphasis() {
    let patch = concat!(
        "diff --ord a/src/lib.rs b/src/lib.rs\n",
        "--- a/src/lib.rs\n",
        "+++ b/src/lib.rs\n",
        "@@ -1,4 +1,5 @@\n",
        " fn greet() {\n",
        "-    let value = old_name();\n",
        "+    let value = new_name();\n",
        "+    let extra = 42;\n",
        " }\n",
    );
    let mut app = make_diff_app(vec![make_diff_file("src/lib.rs", patch)]);
    assert_eq!(app.diff_layout, DiffLayout::Unified);

    let unified_screen = buffer_to_string(&render_buffer(&app, 140, 20));
    assert!(
        unified_screen.contains("Unified Patch"),
        "expected Unified Patch title:\n{unified_screen}"
    );

    // Toggle to side-by-side with `v`.
    app.handle_key(key(KeyCode::Char('v')));
    assert_eq!(app.diff_layout, DiffLayout::SideBySide);

    let buf = render_buffer(&app, 140, 20);
    let split_screen = buffer_to_string(&buf);
    assert!(
        split_screen.contains("Side-by-Side Diff"),
        "expected Side-by-Side Diff title:\n{split_screen}"
    );

    // Paired deletion and addition must appear on the SAME visual row separated by ` │ `.
    let (_, pair_y) = find_substring_in_buffer(&buf, "old_name").expect("deleted token");
    let pair_row = row_text(&buf, pair_y);
    assert!(
        pair_row.contains("new_name"),
        "expected paired addition on same row as deletion:\n{pair_row}"
    );
    assert!(
        pair_row.contains(" │ "),
        "expected center divider between columns:\n{pair_row}"
    );
    assert!(
        pair_row.contains("   2 -") && pair_row.contains("   2 +"),
        "expected aligned old/new line numbers on paired row:\n{pair_row}"
    );

    // Preserved syntax highlighting (`let` -> magenta) and intraline emphasis (`old_name` / `new_name`).
    let old_col = col_of(&pair_row, "old_name");
    assert_eq!(buf[(old_col, pair_y)].fg, Color::Red);
    assert!(buf[(old_col, pair_y)].modifier.contains(Modifier::REVERSED));
    assert!(buf[(old_col, pair_y)].modifier.contains(Modifier::BOLD));

    let new_col = col_of(&pair_row, "new_name");
    assert_eq!(buf[(new_col, pair_y)].fg, Color::Green);
    assert!(buf[(new_col, pair_y)].modifier.contains(Modifier::REVERSED));
    assert!(buf[(new_col, pair_y)].modifier.contains(Modifier::BOLD));

    let let_col = col_of(&pair_row, "let");
    assert_eq!(buf[(let_col, pair_y)].fg, Color::Magenta);

    // Unpaired extra addition sits on the right column with blank left column, and closing `}` aligns on both sides.
    let (_, extra_y) = find_substring_in_buffer(&buf, "extra = 42").expect("extra added line");
    let extra_row = row_text(&buf, extra_y);
    assert!(
        extra_row.contains(" │    3 +"),
        "expected unpaired addition on right column:\n{extra_row}"
    );
    let (_, close_y) = find_substring_in_buffer(&buf, "   3  }").expect("closing brace on left");
    let close_row = row_text(&buf, close_y);
    assert!(
        close_row.contains("   4  }"),
        "expected closing brace aligned on right column with new line number 4:\n{close_row}"
    );

    // Pressing `v` again returns to Unified Patch.
    app.handle_key(key(KeyCode::Char('v')));
    assert_eq!(app.diff_layout, DiffLayout::Unified);
    let back_screen = buffer_to_string(&render_buffer(&app, 140, 20));
    assert!(back_screen.contains("Unified Patch"));
}

#[test]
fn narrow_terminal_falls_back_to_unified_without_erasing_split_preference() {
    let patch = concat!(
        "@@ -1,2 +1,2 @@\n",
        "-let alpha = old_one();\n",
        "+let alpha = new_one();\n",
        " let tail = true;\n",
    );
    let mut app = make_diff_app(vec![make_diff_file("src/narrow.rs", patch)]);
    app.handle_key(key(KeyCode::Char('v')));
    assert_eq!(app.diff_layout, DiffLayout::SideBySide);

    // At 80 cols, right pane is 70% = 56 cols -> 54 inner cols (< 60 threshold).
    let narrow_screen = buffer_to_string(&render_buffer(&app, 80, 18));
    assert_eq!(
        app.diff_layout,
        DiffLayout::SideBySide,
        "narrow fallback must preserve user's SideBySide preference"
    );
    assert!(
        narrow_screen.contains("Unified Patch [Narrow]"),
        "expected narrow-fallback indicator in title:\n{narrow_screen}"
    );
    assert!(
        narrow_screen.contains("   1     : -let alpha = old_one();"),
        "expected unified dual-gutter rendering during narrow fallback:\n{narrow_screen}"
    );

    // Widening back to 120 cols (82 inner cols >= 60) automatically resumes Side-by-Side.
    let wide_screen = buffer_to_string(&render_buffer(&app, 120, 18));
    assert!(
        wide_screen.contains("Side-by-Side Diff"),
        "expected split view to resume automatically when widened:\n{wide_screen}"
    );
    assert!(
        !wide_screen.contains("[Narrow]"),
        "narrow indicator should disappear once widened:\n{wide_screen}"
    );
}

#[test]
fn split_mode_supports_synchronized_horizontal_pan_and_per_column_wrapping() {
    let left_pad = "L".repeat(45);
    let right_pad = "R".repeat(45);
    let patch =
        format!("@@ -1,2 +1,2 @@\n-{left_pad}OLD_TAIL\n+{right_pad}NEW_TAIL\n after_context();\n");
    let mut app = make_diff_app(vec![make_diff_file("src/long.rs", &patch)]);
    app.handle_key(key(KeyCode::Char('v')));

    // Initially at hscroll=0, tails are clipped in both columns.
    let initial = buffer_to_string(&render_buffer(&app, 120, 18));
    assert!(!initial.contains("OLD_TAIL"));
    assert!(!initial.contains("NEW_TAIL"));

    // Pan right synchronously with `l` until both OLD_TAIL and NEW_TAIL appear on the same row.
    for _ in 0..8 {
        app.handle_key(key(KeyCode::Char('l')));
    }
    assert_eq!(app.diff_hscroll, 32);
    let panned_buf = render_buffer(&app, 120, 18);
    let panned = buffer_to_string(&panned_buf);
    assert!(
        panned.contains("[Col +32]"),
        "expected [Col +32] in split title:\n{panned}"
    );
    let (_, tail_y) = find_substring_in_buffer(&panned_buf, "OLD_TAIL").expect("left tail");
    let tail_row = row_text(&panned_buf, tail_y);
    assert!(
        tail_row.contains("NEW_TAIL"),
        "expected synchronized right tail on same row:\n{tail_row}"
    );

    // Home resets hscroll to 0.
    app.handle_key(key(KeyCode::Home));
    assert_eq!(app.diff_hscroll, 0);

    // Toggle wrap ON (`W`): both tails become visible via per-column cell wrapping,
    // and `after_context()` stays horizontally aligned on both sides.
    app.handle_key(key(KeyCode::Char('W')));
    assert!(app.wrap_code);
    let wrapped_buf = render_buffer(&app, 120, 18);
    let wrapped = buffer_to_string(&wrapped_buf);
    assert!(
        wrapped.contains("[Wrap]"),
        "expected [Wrap] in split title:\n{wrapped}"
    );
    assert!(
        wrapped.contains("OLD_TAIL") && wrapped.contains("NEW_TAIL"),
        "expected both wrapped tails visible:\n{wrapped}"
    );
    let (_, ctx_y) =
        find_substring_in_buffer(&wrapped_buf, "   2  after_context()").expect("wrapped context");
    let ctx_row = row_text(&wrapped_buf, ctx_y);
    assert!(
        ctx_row.contains(" │    2  after_context()"),
        "expected context row aligned after wrapped split pair:\n{ctx_row}"
    );
}

#[test]
fn split_mode_preserves_hunk_navigation_and_selection_parity_wrapped_and_unwrapped() {
    let long_seg = "token ".repeat(18);
    let patch = format!(
        concat!(
            "diff --ord a/src/hunks.rs b/src/hunks.rs\n",
            "--- a/src/hunks.rs\n",
            "+++ b/src/hunks.rs\n",
            "@@ -1,3 +1,3 @@\n",
            "-let first_old = \"{seg}H1_OLD\";\n",
            "+let first_new = \"{seg}H1_NEW\";\n",
            " let sep_1 = 1;\n",
            "@@ -20,3 +20,3 @@\n",
            "-let second_old = \"{seg}H2_OLD\";\n",
            "+let second_new = \"{seg}H2_NEW\";\n",
            " let sep_2 = 2;\n",
            "@@ -40,2 +40,2 @@\n",
            "-let third_old = 3;\n",
            "+let third_new = 4;\n",
        ),
        seg = long_seg
    );
    let mut app = make_diff_app(vec![make_diff_file("src/hunks.rs", &patch)]);
    app.handle_key(key(KeyCode::Char('v')));
    let _ = render_buffer(&app, 120, 16);

    // Unwrapped split mode: `{` / `}` / `Space` focus & select exact 1-based hunk numbers.
    assert_eq!(app.focused_diff_hunk_number(), Some(1));
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.selected_hunk_specs(), vec!["src/hunks.rs:1"]);

    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.focused_diff_hunk_number(), Some(2));
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.selected_hunk_specs(), vec!["src/hunks.rs:1,2"]);

    let h2_screen = buffer_to_string(&render_buffer(&app, 120, 16));
    assert!(
        h2_screen.contains(">[x] #2 @@ -20,3 +20,3 @@"),
        "expected focused selected hunk #2 in split mode:\n{h2_screen}"
    );

    // Toggle wrap ON (`W`): hunk #3 stepping still scrolls to exact wrapped visual row.
    app.handle_key(key(KeyCode::Char('W')));
    let _ = render_buffer(&app, 120, 16);
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.focused_diff_hunk_number(), Some(3));
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.selected_hunk_specs(), vec!["src/hunks.rs:1,2,3"]);

    let h3_screen = buffer_to_string(&render_buffer(&app, 120, 16));
    assert!(
        h3_screen.contains(">[x] #3 @@ -40,2 +40,2 @@"),
        "expected focused selected hunk #3 in wrapped split mode:\n{h3_screen}"
    );

    // Step back with `{` and clear selection with `c`.
    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.focused_diff_hunk_number(), Some(2));
    app.handle_key(key(KeyCode::Char('c')));
    assert_eq!(app.selected_hunk_count(), 0);
}

#[test]
fn split_mode_search_finds_highlights_scrolls_and_handles_multibyte_utf8_and_sanitization() {
    let mut patch = String::from("@@ -1,22 +1,22 @@\n");
    patch.push_str("-let s = \"café 東京 🚀 \x1b\u{202e}old_needle\";\n");
    patch.push_str("+let s = \"café 東京 🚀 \x07new_needle\";\n");
    for i in 0..18 {
        patch.push_str(&format!(" let filler_{i} = {i};\n"));
    }
    patch.push_str("-let bottom = \"old_needle_end\";\n");
    patch.push_str("+let bottom = \"new_needle_end\";\n");

    let mut app = make_diff_app(vec![make_diff_file("src/utf8.rs", &patch)]);
    app.focused_pane = PaneFocus::Right;
    app.handle_key(key(KeyCode::Char('v')));
    let _ = render_buffer(&app, 180, 16);

    // Search for `needle` across both columns.
    app.handle_key(key(KeyCode::Char('/')));
    type_str(&mut app, "needle");
    app.handle_key(key(KeyCode::Enter));

    // 4 matches total: old_needle (left), new_needle (right), old_needle_end (left), new_needle_end (right).
    assert_eq!(app.pane_search(Tab::Diff).matches.len(), 4);
    assert_eq!(app.pane_search(Tab::Diff).active_match, 0);

    let top_buf = render_buffer(&app, 180, 16);
    let top_screen = buffer_to_string(&top_buf);
    assert!(
        top_screen.contains("/needle [1/4]"),
        "expected [1/4] counter in split search title:\n{top_screen}"
    );
    // Unsafe controls must be neutralized in split output.
    assert!(!top_screen.contains('\x1b'));
    assert!(!top_screen.contains('\u{202e}'));
    assert!(!top_screen.contains('\x07'));

    // Step through matches with `n` down to the off-screen bottom row.
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.pane_search(Tab::Diff).active_match, 1);
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.pane_search(Tab::Diff).active_match, 2);
    assert!(
        app.diff_scroll > 0,
        "expected split search to scroll vertically to off-screen match"
    );
    let bottom_screen = buffer_to_string(&render_buffer(&app, 180, 16));
    assert!(
        bottom_screen.contains("old_needle_end") && bottom_screen.contains("new_needle_end"),
        "expected bottom split matches visible after scrolling:\n{bottom_screen}"
    );

    // Also verify multibyte UTF-8 wrapping + horizontal panning never panics.
    app.handle_key(key(KeyCode::Char('W')));
    let _ = render_buffer(&app, 120, 16);
    app.handle_key(key(KeyCode::Char('W')));
    app.handle_key(key(KeyCode::Char('l')));
    let _ = render_buffer(&app, 120, 16);
}

#[test]
fn diff_config_section_and_custom_toggle_keybinding_apply_and_update_help() {
    let loaded = parse_config_str(
        r#"
[diff]
layout = "side-by-side"
wrap = true

[keys]
toggle_diff_layout = "V"
"#,
    );
    assert!(
        loaded.warnings.is_empty(),
        "unexpected config warnings: {:?}",
        loaded.warnings
    );
    assert_eq!(loaded.diff_layout, DiffLayout::SideBySide);
    assert_eq!(loaded.diff_wrap, Some(true));
    assert_eq!(
        loaded.keymap.resolve(key(KeyCode::Char('V')), Tab::Diff),
        Some(Action::ToggleDiffLayout)
    );
    // Scoped to Tab::Diff only.
    assert_ne!(
        loaded.keymap.resolve(key(KeyCode::Char('V')), Tab::Status),
        Some(Action::ToggleDiffLayout)
    );

    let mut app = make_diff_app(vec![make_diff_file(
        "src/a.rs",
        "@@ -1,1 +1,1 @@\n-a\n+b\n",
    )]);
    app.apply_config(loaded);
    assert_eq!(app.diff_layout, DiffLayout::SideBySide);
    assert!(app.wrap_code);

    // Pane title and help modal reflect the custom `V` binding.
    let diff_screen = buffer_to_string(&render_buffer(&app, 120, 18));
    assert!(
        diff_screen.contains("Side-by-Side Diff [Wrap]") && diff_screen.contains("V:view"),
        "expected custom binding and wrap indicator in title:\n{diff_screen}"
    );
    app.show_help = true;
    let help_screen = buffer_to_string(&render_buffer(&app, 120, 34));
    assert!(
        help_screen.contains("V: Diff layout"),
        "expected remapped diff layout key in help modal:\n{help_screen}"
    );

    // Invalid `[diff]` values produce non-fatal warnings and fall back to defaults.
    let bad = parse_config_str(
        r#"
[diff]
layout = "diagonal"
wrap = "yes"
bogus = true
"#,
    );
    assert_eq!(bad.diff_layout, DiffLayout::Unified);
    assert_eq!(bad.diff_wrap, None);
    assert_eq!(bad.warnings.len(), 3, "{:?}", bad.warnings);
}
