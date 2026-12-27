use super::*;
use crate::commands::file_diff::{diff_text_hunks, DEFAULT_CONTEXT_LINES};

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

#[test]
fn format_hunk_for_editor_uses_consistent_crlf_for_uniform_crlf_hunk() {
    let before = b"one\r\ntwo\r\nthree\r\n";
    let after = b"one\r\nTWO\r\nthree\r\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    assert_eq!(hunks.len(), 1);

    let template = format_hunk_for_editor(b"win.txt", &hunks[0]);
    assert!(template.ends_with("\r\n"), "{template:?}");
    for segment in template.split_terminator('\n') {
        assert!(
            segment.ends_with('\r'),
            "expected every line to end with CRLF, got {segment:?}"
        );
        assert!(
            !segment.ends_with("\r\r"),
            "must not double carriage returns, got {segment:?}"
        );
    }

    // Saving unchanged applies cleanly and preserves exact CRLF bytes.
    let parsed = parse_edited_hunk(&template, &hunks[0]).unwrap();
    assert_eq!(apply_hunks_exact(before, &[parsed]).unwrap(), after);
}

#[test]
fn parse_edited_hunk_preserves_crlf_when_edited_in_crlf_or_lf_editor() {
    let before = b"one\r\ntwo\r\nthree\r\n";
    let after = b"one\r\nTWO_A\r\nTWO_B\r\nthree\r\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    assert_eq!(hunks.len(), 1);

    let template = format_hunk_for_editor(b"win.txt", &hunks[0]);

    // 1. CRLF-preserving editor replaces +TWO_A and removes +TWO_B.
    let crlf_edited = template
        .replace("+TWO_A\r\n", "+EDITED\r\n")
        .replace("+TWO_B\r\n", "");
    let parsed_crlf = parse_edited_hunk(&crlf_edited, &hunks[0]).unwrap();
    assert_eq!(
        apply_hunks_exact(before, &[parsed_crlf]).unwrap(),
        b"one\r\nEDITED\r\nthree\r\n"
    );

    // 2. Unix editor normalizes the entire buffer from CRLF to LF.
    let lf_normalized = crlf_edited.replace("\r\n", "\n");
    assert!(!lf_normalized.contains('\r'));
    let parsed_lf = parse_edited_hunk(&lf_normalized, &hunks[0]).unwrap();
    assert_eq!(
        apply_hunks_exact(before, &[parsed_lf]).unwrap(),
        b"one\r\nEDITED\r\nthree\r\n"
    );
}

#[test]
fn parse_edited_hunk_preserves_crlf_with_no_trailing_newline_at_eof() {
    let before = b"first\r\nsecond\r\ntail";
    let after = b"first\r\nSECOND\r\ntail_new";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    assert_eq!(hunks.len(), 1);

    let template = format_hunk_for_editor(b"eof.txt", &hunks[0]);
    // Every line in the temp file is CRLF-terminated.
    for segment in template.split_terminator('\n') {
        assert!(segment.ends_with('\r'), "expected CRLF line: {segment:?}");
    }

    // CRLF editor save unchanged.
    let parsed_crlf = parse_edited_hunk(&template, &hunks[0]).unwrap();
    assert_eq!(apply_hunks_exact(before, &[parsed_crlf]).unwrap(), after);

    // LF-normalized editor save.
    let lf_normalized = template.replace("\r\n", "\n");
    let parsed_lf = parse_edited_hunk(&lf_normalized, &hunks[0]).unwrap();
    assert_eq!(apply_hunks_exact(before, &[parsed_lf]).unwrap(), after);
}

#[test]
fn parse_edited_hunk_preserves_mixed_lf_and_crlf_per_line() {
    let before = b"crlf_ctx\r\nlf_old\ncrlf_end\r\n";
    let after = b"crlf_ctx\r\nlf_new\ncrlf_end\r\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    assert_eq!(hunks.len(), 1);

    let template = format_hunk_for_editor(b"mixed.txt", &hunks[0]);
    // Comments use LF when the hunk is not uniformly CRLF.
    assert!(template.starts_with("# Manual hunk edit mode -- see bottom for a quick guide.\n"));
    assert!(template.contains(" crlf_ctx\r\n"));
    assert!(template.contains("-lf_old\n"));
    assert!(template.contains("+lf_new\n"));

    let edited_text = template.replace("+lf_new\n", "+lf_edited\n");
    let parsed = parse_edited_hunk(&edited_text, &hunks[0]).unwrap();
    assert_eq!(
        apply_hunks_exact(before, &[parsed]).unwrap(),
        b"crlf_ctx\r\nlf_edited\ncrlf_end\r\n"
    );
}

#[test]
fn parse_edited_hunk_preserves_embedded_cr_and_blank_crlf_context() {
    let before = b"a\rb\r\n\r\nold\r\n";
    let after = b"a\rb\r\n\r\nnew\r\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    assert_eq!(hunks.len(), 1);

    let template = format_hunk_for_editor(b"embedded.txt", &hunks[0]);
    // Simulate an editor stripping the leading space on the blank context line.
    let stripped_blank = template.replace("\r\n \r\n", "\r\n\r\n");
    let parsed = parse_edited_hunk(&stripped_blank, &hunks[0]).unwrap();
    assert_eq!(apply_hunks_exact(before, &[parsed]).unwrap(), after);
}
