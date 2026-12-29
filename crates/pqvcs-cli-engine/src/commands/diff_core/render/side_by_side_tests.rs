use pqvcs_kernel::history::EntryKind;

use super::{render_patches_with_layout, PatchLayout, PatchRenderMode, SideBySideOverflow};
use crate::commands::diff_core::{DiffChangeKind, FileDiff};
use crate::term::{strip_ansi, Style};

fn text_file_diff(path: &[u8], patch: &str) -> FileDiff {
    FileDiff {
        path: path.to_vec(),
        old_path: None,
        similarity: None,
        change: DiffChangeKind::Modified,
        before_kind: Some(EntryKind::File),
        after_kind: Some(EntryKind::File),
        binary: false,
        insertions: Some(1),
        deletions: Some(1),
        patch: Some(patch.to_owned()),
    }
}

#[test]
fn side_by_side_wrap_renders_long_modified_lines_and_intraline_emphasis_past_column_53() {
    // At width 120 with 3-char gutter, content_width = (120 - 3) / 2 - 5 = 53.
    let prefix = "let result = compute_long_pipeline_stage(first_arg, second_arg, ";
    let old_line = format!("{prefix}old_trailing_token, final_flag);");
    let new_line = format!("{prefix}new_trailing_token, final_flag);");
    assert!(old_line.len() > 80);
    let patch = format!(
        "\
diff --ord a/long.rs b/long.rs
--- a/long.rs
+++ b/long.rs
@@ -1,3 +1,3 @@
 fn start() {{
-{old_line}
+{new_line}
 }}
"
    );
    let diffs = [text_file_diff(b"long.rs", &patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_with_layout(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchLayout::SideBySide {
            width: 120,
            overflow: SideBySideOverflow::Wrap,
        },
        false,
        PatchRenderMode::Raw,
    );
    render_patches_with_layout(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchLayout::SideBySide {
            width: 120,
            overflow: SideBySideOverflow::Wrap,
        },
        true,
        PatchRenderMode::Raw,
    );

    assert_eq!(strip_ansi(&colored), plain);
    // All text past column 53 is visible on continuation rows.
    assert!(plain.contains("old_trailing_token"), "{plain}");
    assert!(plain.contains("new_trailing_token"), "{plain}");
    assert!(plain.contains("final_flag);"), "{plain}");
    // Intraline emphasis highlights the changed suffix on the continuation row.
    assert!(
        colored.contains("\x1b[1;7;31mold_trailing_token\x1b[0m"),
        "{colored}"
    );
    assert!(
        colored.contains("\x1b[1;7;32mnew_trailing_token\x1b[0m"),
        "{colored}"
    );

    // Every body row aligns the center divider at column 58 (3 + 2 + 53).
    let body_lines: Vec<&str> = plain.lines().skip(4).collect();
    assert_eq!(
        body_lines.len(),
        4,
        "expected 1 + 2 wrapped + 1 rows:\n{plain}"
    );
    for line in &body_lines {
        let idx = line.find(" |").expect("divider present");
        assert_eq!(
            crate::display::display_width(&line[..idx]),
            58,
            "misaligned divider in row: {line:?}\n{plain}"
        );
    }
    // Continuation row has blank gutters (no repeated line number `2`).
    assert!(
        body_lines[2].starts_with("     "),
        "continuation row must have blank gutter: {:?}",
        body_lines[2]
    );
    assert!(
        body_lines[2].contains(" |      "),
        "continuation right gutter must be blank: {:?}",
        body_lines[2]
    );
}

#[test]
fn side_by_side_wrap_aligns_context_delete_add_asymmetric_and_unicode_rows() {
    // At width 64 with 3-char gutter, pane_width = 30, content_width = 25.
    let long_ctx = "context_line_with_日本語_and_e\u{0301}_exceeding_width";
    let long_del = "deleted_only_line_exceeding_pane_width_clearly";
    let long_add = "added_only_line_with_😀_emoji_exceeding_pane_width";
    let short_old = "short";
    let long_new = "short_then_much_longer_replacement_across_multiple_rows";
    let patch = format!(
        "\
diff --ord a/mix.txt b/mix.txt
--- a/mix.txt
+++ b/mix.txt
@@ -1,4 +1,5 @@
 {long_ctx}
-{short_old}
-{long_del}
+{long_new}
+{long_add}
+{long_add}
\\ No newline at end of file
@@ -10,2 +11,1 @@
-{long_del}
 {long_ctx}
"
    );
    let diffs = [text_file_diff(b"mix.txt", &patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_with_layout(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchLayout::SideBySide {
            width: 64,
            overflow: SideBySideOverflow::Wrap,
        },
        false,
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_with_layout(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchLayout::SideBySide {
            width: 64,
            overflow: SideBySideOverflow::Wrap,
        },
        true,
        PatchRenderMode::TerminalSanitized,
    );

    assert_eq!(strip_ansi(&colored), plain);
    assert!(plain.contains("exceeding_width"), "{plain}");
    assert!(plain.contains("clearly"), "{plain}");
    assert!(plain.contains("placement_across_multiple"), "{plain}");
    assert!(plain.contains("_rows"), "{plain}");
    assert!(plain.contains("end of f"), "{plain}");
    assert!(plain.contains("ile"), "{plain}");

    // Every body row aligns the center divider at column 30 (3 + 2 + 25) and never exceeds width 64.
    let body_lines: Vec<&str> = plain
        .lines()
        .skip(4)
        .filter(|line| !line.starts_with("@@ "))
        .collect();
    assert!(body_lines.len() >= 10, "{plain}");
    for line in &body_lines {
        let idx = line.find(" |").expect("divider present");
        assert_eq!(
            crate::display::display_width(&line[..idx]),
            30,
            "misaligned divider in row: {line:?}\n{plain}"
        );
        assert!(
            crate::display::display_width(line) <= 64,
            "row exceeded total width 64: {line:?}\n{plain}"
        );
    }
}

#[test]
fn side_by_side_truncate_appends_overflow_marker_only_when_clipped() {
    // At width 80 with 3-char gutter, content_width = 33.
    let fits_exact = "F".repeat(33);
    let too_long_old = format!("{}OLD_TAIL", "a".repeat(30));
    let too_long_new = format!("{}NEW_TAIL", "b".repeat(30));
    let cjk_overflow = "日本語".repeat(7); // 42 columns > 33
    let patch = format!(
        "\
diff --ord a/trunc.txt b/trunc.txt
--- a/trunc.txt
+++ b/trunc.txt
@@ -1,3 +1,3 @@
 {fits_exact}
-{too_long_old}
-{cjk_overflow}
+{too_long_new}
+{cjk_overflow}
"
    );
    let diffs = [text_file_diff(b"trunc.txt", &patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_with_layout(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchLayout::SideBySide {
            width: 80,
            overflow: SideBySideOverflow::Truncate,
        },
        false,
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_with_layout(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchLayout::SideBySide {
            width: 80,
            overflow: SideBySideOverflow::Truncate,
        },
        true,
        PatchRenderMode::TerminalSanitized,
    );

    assert_eq!(strip_ansi(&colored), plain);
    let body_lines: Vec<&str> = plain.lines().skip(4).collect();
    assert_eq!(
        body_lines.len(),
        3,
        "truncate mode keeps 1 row per line:\n{plain}"
    );

    // Line 1 fits exactly in 33 columns -> NO overflow marker.
    assert!(
        !body_lines[0].contains('…'),
        "fitting line must not show overflow marker: {:?}",
        body_lines[0]
    );
    assert_eq!(
        body_lines[0],
        format!("  1  {fits_exact} |   1  {fits_exact}")
    );

    // Line 2 exceeds 33 columns -> visible overflow marker `…` in both panes.
    assert_eq!(
        body_lines[1].matches('…').count(),
        2,
        "clipped pair must show overflow marker in both panes: {:?}",
        body_lines[1]
    );
    assert!(!body_lines[1].contains("OLD_TAIL"), "{plain}");
    assert!(!body_lines[1].contains("NEW_TAIL"), "{plain}");

    // Line 3 has wide CJK glyphs -> fits within 33 columns with `…` and aligned divider.
    assert_eq!(
        body_lines[2].matches('…').count(),
        2,
        "clipped CJK pair must show overflow marker in both panes: {:?}",
        body_lines[2]
    );
    for line in &body_lines {
        let idx = line.find(" |").expect("divider present");
        assert_eq!(
            crate::display::display_width(&line[..idx]),
            38,
            "misaligned divider in row: {line:?}\n{plain}"
        );
        assert!(
            crate::display::display_width(line) <= 80,
            "row exceeded width 80: {line:?}\n{plain}"
        );
    }
}
