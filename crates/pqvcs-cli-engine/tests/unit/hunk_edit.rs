use pqvcs_cli_engine::commands::apply_core::hunk::apply_hunks_exact;
use pqvcs_cli_engine::commands::file_diff::hunk_edit::{format_hunk_for_editor, parse_edited_hunk};
use pqvcs_cli_engine::commands::file_diff::{diff_text_hunks, DEFAULT_CONTEXT_LINES};

#[test]
fn parse_edited_hunk_recounts_and_applies_cleanly() {
    let before = b"a\nb\nc\nd\n";
    let after = b"a\nB1\nB2\nc\nd\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    assert_eq!(hunks.len(), 1);

    let template = format_hunk_for_editor(b"demo.txt", &hunks[0]);
    // Drop the "+B2" line from the formatted hunk.
    let edited_text: String = template
        .lines()
        .filter(|l| *l != "+B2")
        .map(|l| format!("{l}\n"))
        .collect();

    let edited = parse_edited_hunk(&edited_text, &hunks[0]).unwrap();
    assert_eq!(edited.old_count, 4);
    assert_eq!(edited.new_count, 4);
    assert_eq!(
        apply_hunks_exact(before, &[edited]).unwrap(),
        b"a\nB1\nc\nd\n"
    );
}

#[test]
fn parse_edited_hunk_rejects_invalid_prefix() {
    let before = b"a\nb\n";
    let after = b"a\nB\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    let err = parse_edited_hunk("@@ -1,2 +1,2 @@\n!bad line\n", &hunks[0]).unwrap_err();
    assert!(err.to_string().contains("unexpected line prefix"), "{err}");
}
