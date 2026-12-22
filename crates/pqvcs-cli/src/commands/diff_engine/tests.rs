use super::*;
use crate::commands::file_diff::MAX_EDIT_DISTANCE;

#[test]
fn unified_hunk_splits_distant_edits_and_merges_close_edits() {
    let old = b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n";
    let new = b"l1\nL2\nl3\nl4\nl5\nl6\nl7\nl8\nL9\nl10\n";
    // With context=1, edits at line 2 and line 9 stay in two separate hunks.
    let (hunks, ins, del, eol) = compute_text_diff(old, new, 1);
    assert_eq!((ins, del, eol), (2, 2, false));
    assert_eq!(hunks.len(), 2);
    assert_eq!(
        (
            hunks[0].old_start,
            hunks[0].old_count,
            hunks[0].new_start,
            hunks[0].new_count
        ),
        (1, 3, 1, 3)
    );
    assert_eq!(
        (
            hunks[1].old_start,
            hunks[1].old_count,
            hunks[1].new_start,
            hunks[1].new_count
        ),
        (8, 3, 8, 3)
    );

    // With context=3, windows overlap and merge into one hunk.
    let (merged, _, _, _) = compute_text_diff(old, new, 3);
    assert_eq!(merged.len(), 1);
}

#[test]
fn max_edit_distance_fallback_preserves_prefix_and_suffix_without_panicking() {
    let mut old = String::from("shared_head\n");
    let mut new = String::from("shared_head\n");
    let count = MAX_EDIT_DISTANCE / 2 + 100;
    for i in 0..count {
        let _ = writeln!(old, "old_line_{i}");
        let _ = writeln!(new, "new_line_{i}");
    }
    old.push_str("shared_tail\n");
    new.push_str("shared_tail\n");

    let (hunks, ins, del, eol) = compute_text_diff(old.as_bytes(), new.as_bytes(), 1);
    assert!(!eol);
    assert_eq!(ins, count);
    assert_eq!(del, count);
    assert_eq!(hunks.len(), 1);
    assert_eq!(
        hunks[0].lines.first(),
        Some(&HunkLine::Context(b"shared_head".to_vec()))
    );
    assert_eq!(
        hunks[0].lines.last(),
        Some(&HunkLine::Context(b"shared_tail".to_vec()))
    );
}

#[test]
fn line_endings_only_diff_reports_flag_and_zero_counts() {
    let (hunks, ins, del, eol) = compute_text_diff(b"a\nb\n", b"a\r\nb\r\n", 3);
    assert!(hunks.is_empty());
    assert_eq!((ins, del), (0, 0));
    assert!(eol);
}

#[test]
fn stat_bar_scales_large_changes_to_max_width() {
    let (plus, minus) = scale_stat_bar(800, 200, 1_000);
    assert!(plus + minus <= MAX_STAT_BAR_WIDTH);
    assert!(plus > minus);
    assert!(minus >= 1);
}

#[test]
fn text_line_stats_returns_none_for_binary() {
    assert_eq!(text_line_stats(b"a\nb\n", b"a\nc\nd\n"), Some((2, 1)));
    assert_eq!(text_line_stats(b"a\x00b", b"a\nb"), None);
    assert_eq!(text_line_stats(b"a\nb", b"a\x00b"), None);
}
