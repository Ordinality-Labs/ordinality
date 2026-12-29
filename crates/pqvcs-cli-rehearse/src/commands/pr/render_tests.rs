//! Unit tests for shared `ord pr` multiline sanitization and semantic styling helpers.

use super::render::{
    sanitize_multiline_comment, style_review_decision, style_review_state_badge,
    style_stack_checks_summary, style_thread_status_badge,
};
use crate::term::{strip_ansi, Style};

#[test]
fn sanitize_multiline_comment_normalizes_crlf_and_escapes_unsafe_bytes() {
    assert_eq!(
        sanitize_multiline_comment("line 1\r\n\tline 2\nline 3"),
        "line 1\n\tline 2\nline 3"
    );
    assert_eq!(
        sanitize_multiline_comment("bad \x1b[31mred\x1b[0m\rmid\r\nnext\u{202e}rtl\r"),
        "bad \\x1b[31mred\\x1b[0m\\x0dmid\nnext\\xe2\\x80\\xaertl\\x0d"
    );
}

#[test]
fn semantic_review_and_stack_helpers_preserve_plain_text_and_style_distinctly() {
    let plain = Style::plain();
    let colored = Style::colored();

    for decision in [
        None,
        Some("APPROVED"),
        Some("CHANGES_REQUESTED"),
        Some("REVIEW_REQUIRED"),
        Some("OTHER"),
    ] {
        let p = style_review_decision(plain, decision);
        let c = style_review_decision(colored, decision);
        assert!(!p.as_bytes().contains(&0x1b));
        assert!(c.as_bytes().contains(&0x1b));
        assert_eq!(strip_ansi(&c), p);
    }

    for state in [
        "APPROVED",
        "CHANGES_REQUESTED",
        "PENDING",
        "COMMENTED",
        "DISMISSED",
    ] {
        let p = style_review_state_badge(plain, state);
        let c = style_review_state_badge(colored, state);
        assert!(!p.as_bytes().contains(&0x1b));
        assert!(c.as_bytes().contains(&0x1b));
        assert_eq!(strip_ansi(&c), p);
    }

    let resolved_c = style_thread_status_badge(colored, true);
    let unresolved_c = style_thread_status_badge(colored, false);
    assert_ne!(resolved_c, unresolved_c);
    assert_eq!(strip_ansi(&resolved_c), "[resolved]");
    assert_eq!(strip_ansi(&unresolved_c), "[unresolved]");
    assert_eq!(style_thread_status_badge(plain, true), "[resolved]");
    assert_eq!(style_thread_status_badge(plain, false), "[unresolved]");

    for (overall, total, pass, fail, pending) in [
        ("none", 0, 0, 0, 0),
        ("pass", 2, 2, 0, 0),
        ("fail", 2, 1, 1, 0),
        ("pending", 2, 1, 0, 1),
    ] {
        let p = style_stack_checks_summary(plain, overall, total, pass, fail, pending);
        let c = style_stack_checks_summary(colored, overall, total, pass, fail, pending);
        assert!(!p.as_bytes().contains(&0x1b));
        assert!(c.as_bytes().contains(&0x1b));
        assert_eq!(strip_ansi(&c), p);
    }
}
