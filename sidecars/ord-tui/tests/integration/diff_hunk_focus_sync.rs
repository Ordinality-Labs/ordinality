//! Tests for synchronizing `diff_focused_hunk` and `diff_scroll` across
//! keyboard hunk stepping (`{`/`}`), manual scrolling, mouse wheel scrolling,
//! in-pane search, diff file filtering, bidirectional `Space` toggling, and
//! wrapped vs unwrapped modes (`W`).

use crossterm::event::{KeyCode, KeyModifiers, MouseEvent, MouseEventKind};

use crate::common::input::{ctrl, key};
use crate::common::process::dummy_client;
use crate::common::render::{buffer_to_string, render_buffer};
use ord_tui::app::{App, PaneFocus, Tab};
use ord_tui::model::{DiffData, DiffFile, DiffSummary};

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

fn wheel_event(kind: MouseEventKind, column: u16, row: u16) -> MouseEvent {
    MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    }
}

fn build_tall_three_hunk_patch() -> String {
    let mut patch = String::from(
        "diff --ord a/src/tall.rs b/src/tall.rs\n--- a/src/tall.rs\n+++ b/src/tall.rs\n",
    );
    patch.push_str("@@ -1,14 +1,14 @@\n");
    patch.push_str("-let first_old = 1;\n+let first_new = 1;\n");
    for i in 0..12 {
        patch.push_str(&format!(" let ctx_hunk1_{i} = {i};\n"));
    }
    patch.push_str("@@ -30,14 +30,14 @@\n");
    patch.push_str("-let second_old = 2;\n+let second_new = 2;\n");
    for i in 0..12 {
        patch.push_str(&format!(" let ctx_hunk2_{i} = {i};\n"));
    }
    patch.push_str("@@ -60,6 +60,6 @@\n");
    patch.push_str("-let third_old = 3;\n+let third_new = 3;\n");
    for i in 0..4 {
        patch.push_str(&format!(" let ctx_hunk3_{i} = {i};\n"));
    }
    patch
}

fn build_wrapped_three_hunk_patch() -> String {
    let long_seg = "segment ".repeat(24);
    format!(
        concat!(
            "diff --ord a/src/wrap.rs b/src/wrap.rs\n",
            "--- a/src/wrap.rs\n",
            "+++ b/src/wrap.rs\n",
            "@@ -1,3 +1,3 @@\n",
            "-let alpha = \"old {long_seg}ALPHA_END\";\n",
            "+let alpha = \"new {long_seg}ALPHA_END\";\n",
            " let between_1 = 1;\n",
            "@@ -20,3 +20,3 @@\n",
            "-let beta = \"old {long_seg}BETA_END\";\n",
            "+let beta = \"new {long_seg}BETA_END\";\n",
            " let between_2 = 2;\n",
            "@@ -40,2 +40,2 @@\n",
            "-let gamma = \"GAMMA_OLD\";\n",
            "+let gamma = \"GAMMA_NEW\";\n",
        ),
        long_seg = long_seg
    )
}

#[test]
fn first_next_hunk_press_from_top_focuses_hunk_two_and_scrolls_to_header() {
    let patch = build_tall_three_hunk_patch();
    let mut app = make_diff_app(vec![make_diff_file("src/tall.rs", &patch)]);
    let _ = render_buffer(&app, 100, 16);

    assert_eq!(app.diff_scroll, 0);
    assert_eq!(app.focused_diff_hunk_number(), Some(1));

    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.focused_diff_hunk_number(), Some(2));
    // 3 file headers + 1 hunk1 header + 2 diff lines + 12 context lines = line 18.
    assert_eq!(app.diff_scroll, 18);

    let screen = buffer_to_string(&render_buffer(&app, 100, 16));
    assert!(
        screen.contains(">[ ] #2 @@ -30,14 +30,14 @@"),
        "expected hunk #2 header focused and visible:\n{screen}"
    );
}

#[test]
fn wrapped_hunk_stepping_uses_visual_rows_and_clamped_bottom_scroll_stays_synced() {
    let patch = build_wrapped_three_hunk_patch();
    let mut app = make_diff_app(vec![make_diff_file("src/wrap.rs", &patch)]);
    app.wrap_code = true;
    app.focused_pane = PaneFocus::Right;

    // Narrow terminal so long lines wrap into multiple visual rows.
    let _ = render_buffer(&app, 56, 16);
    assert_eq!(app.focused_diff_hunk_number(), Some(1));

    // Step to hunk #2: visual row offset must exceed logical line offset (7).
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.focused_diff_hunk_number(), Some(2));
    assert!(
        app.diff_scroll > 7,
        "wrapped hunk #2 offset should be greater than logical line 7, got {}",
        app.diff_scroll
    );
    let hunk2_screen = buffer_to_string(&render_buffer(&app, 56, 16));
    assert!(
        hunk2_screen.contains(">[ ] #2 @@ -20,3 +20,3 @@"),
        "expected hunk #2 header visible in wrapped view:\n{hunk2_screen}"
    );

    // Step to hunk #3 (near bottom where render clamps vscroll).
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.focused_diff_hunk_number(), Some(3));
    let hunk3_screen = buffer_to_string(&render_buffer(&app, 56, 16));
    assert!(
        hunk3_screen.contains(">[ ] #3 @@ -40,2 +40,2 @@"),
        "expected hunk #3 header visible at bottom of wrapped view:\n{hunk3_screen}"
    );

    // Pressing `}` again at the bottom must stay on hunk #3 instead of re-matching an earlier hunk.
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.focused_diff_hunk_number(), Some(3));

    // Stepping back with `{` returns to hunk #2 and then hunk #1 cleanly.
    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.focused_diff_hunk_number(), Some(2));
    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.focused_diff_hunk_number(), Some(1));
}

#[test]
fn manual_keyboard_mouse_and_search_scroll_resync_diff_focused_hunk() {
    let patch = build_tall_three_hunk_patch();
    let mut app = make_diff_app(vec![make_diff_file("src/tall.rs", &patch)]);
    app.focused_pane = PaneFocus::Right;
    let _ = render_buffer(&app, 100, 16);
    assert_eq!(app.focused_diff_hunk_number(), Some(1));

    // 1. Jump to bottom with `G` -> focuses hunk #3.
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.focused_diff_hunk_number(), Some(3));

    // 2. Jump to top with `g` -> focuses hunk #1.
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.focused_diff_hunk_number(), Some(1));

    // 3. Half-page down (`Ctrl+d`) / `PageDown` into hunk #2 -> focuses hunk #2.
    app.handle_key(key(KeyCode::PageDown));
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.focused_diff_hunk_number(), Some(2));

    // 4. Scroll back up with `Ctrl+u` / `k` to hunk #1.
    for _ in 0..4 {
        app.handle_key(ctrl('u'));
    }
    assert_eq!(app.focused_diff_hunk_number(), Some(1));

    // 5. Mouse wheel scroll down over the right pane updates focus to hunk #2 and #3.
    for _ in 0..6 {
        assert!(app.handle_mouse(wheel_event(MouseEventKind::ScrollDown, 60, 8)));
    }
    assert_eq!(app.focused_diff_hunk_number(), Some(2));
    for _ in 0..10 {
        assert!(app.handle_mouse(wheel_event(MouseEventKind::ScrollDown, 60, 8)));
    }
    assert_eq!(app.focused_diff_hunk_number(), Some(3));

    // 6. Mouse wheel scroll up returns focus to hunk #1.
    for _ in 0..20 {
        assert!(app.handle_mouse(wheel_event(MouseEventKind::ScrollUp, 60, 8)));
    }
    assert_eq!(app.focused_diff_hunk_number(), Some(1));

    // 7. In-pane search (`/`) jumping to a token in hunk #3 updates focus to hunk #3.
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "third_new".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.focused_diff_hunk_number(), Some(3));
}

#[test]
fn wrapped_pane_search_and_wrap_toggle_keep_focus_and_scroll_aligned() {
    let patch = build_wrapped_three_hunk_patch();
    let mut app = make_diff_app(vec![make_diff_file("src/wrap.rs", &patch)]);
    app.wrap_code = true;
    app.focused_pane = PaneFocus::Right;
    let _ = render_buffer(&app, 56, 16);

    // Search for a token inside hunk #3 while wrap_code is enabled.
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "GAMMA_NEW".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.focused_diff_hunk_number(), Some(3));
    let wrapped_scroll_hunk3 = app.diff_scroll;
    assert!(wrapped_scroll_hunk3 > 10);

    // Clear search, focus hunk #2, then toggle wrap OFF (`W`): diff_scroll recomputes to logical row (clamped).
    app.handle_key(key(KeyCode::Esc));
    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.focused_diff_hunk_number(), Some(2));
    let wrapped_hunk2_scroll = app.diff_scroll;
    assert!(wrapped_hunk2_scroll > 7);

    app.handle_key(key(KeyCode::Char('W')));
    assert!(!app.wrap_code);
    assert_eq!(app.focused_diff_hunk_number(), Some(2));
    assert!(
        app.diff_scroll <= 7,
        "unwrapped diff_scroll should recompute to logical hunk #2 offset (<= 7), got {}",
        app.diff_scroll
    );

    // Toggle wrap back ON (`W`): diff_scroll recomputes back to wrapped visual row.
    app.handle_key(key(KeyCode::Char('W')));
    assert!(app.wrap_code);
    assert_eq!(app.focused_diff_hunk_number(), Some(2));
    assert!(
        app.diff_scroll > 7,
        "re-enabling wrap should restore wrapped visual row offset (> 7), got {}",
        app.diff_scroll
    );
}

#[test]
fn diff_filter_change_resets_diff_focused_hunk_to_zero() {
    let patch_a = build_tall_three_hunk_patch();
    let patch_b = build_tall_three_hunk_patch().replace("tall.rs", "other.rs");
    let mut app = make_diff_app(vec![
        make_diff_file("src/tall.rs", &patch_a),
        make_diff_file("src/other.rs", &patch_b),
    ]);
    let _ = render_buffer(&app, 100, 16);

    // Advance focus to hunk #3 on the first file.
    app.handle_key(key(KeyCode::Char('}')));
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.focused_diff_hunk_number(), Some(3));
    assert!(app.diff_scroll > 0);

    // Filter to the second file via `/`.
    app.focused_pane = PaneFocus::Left;
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "other".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));

    assert_eq!(app.diff_focused_hunk, 0);
    assert_eq!(app.focused_diff_hunk_number(), Some(1));
    assert_eq!(app.diff_scroll, 0);
    assert_eq!(app.diff_hscroll, 0);
}

#[test]
fn space_toggle_scrolls_bidirectionally_when_focused_hunk_is_off_screen() {
    let patch = build_tall_three_hunk_patch();
    let mut app = make_diff_app(vec![make_diff_file("src/tall.rs", &patch)]);
    app.focused_pane = PaneFocus::Right;
    let _ = render_buffer(&app, 100, 16);

    // Scroll down into the middle of hunk #1 so its header (row 3) sits above the viewport,
    // while hunk #2 (row 18) is still below the 8-row viewport [8, 16).
    for _ in 0..8 {
        app.handle_key(key(KeyCode::Char('j')));
    }
    assert_eq!(app.diff_scroll, 8);
    assert_eq!(app.focused_diff_hunk_number(), Some(1));

    // Pressing Space toggles hunk #1 and scrolls UP to bring its header (row 3) into view.
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.selected_hunk_specs(), vec!["src/tall.rs:1"]);
    assert_eq!(
        app.diff_scroll, 3,
        "Space should scroll up to reveal hunk #1 header when scrolled past it"
    );

    // Simulate focused hunk below the viewport (hunk #2 at row 18, scroll at 0, viewport 8).
    app.diff_focused_hunk = 1;
    app.diff_scroll = 0;
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.selected_hunk_specs(), vec!["src/tall.rs:1,2"]);
    assert_eq!(
        app.diff_scroll, 18,
        "Space should scroll down to reveal hunk #2 header when it sits below the viewport"
    );
}
