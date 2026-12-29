use std::borrow::Cow;

use crate::sanitize::{is_unsafe_display_char, sanitize_code_line, sanitize_display};

#[test]
fn clean_ascii_and_utf8_borrow_without_allocation() {
    for sample in [
        "",
        "src/main.rs",
        "C:\\Users\\dev\\repo",
        "café 日本語 😀",
        "normal line with \\n literal",
    ] {
        assert!(matches!(sanitize_display(sample), Cow::Borrowed(s) if s == sample));
        assert!(matches!(sanitize_code_line(sample), Cow::Borrowed(s) if s == sample));
    }
}

#[test]
fn escapes_c0_del_c1_bidi_and_separators() {
    assert_eq!(
        sanitize_display("\x1b]0;ORD_TUI_MARKER\x07"),
        "\\x1b]0;ORD_TUI_MARKER\\x07"
    );
    assert_eq!(
        sanitize_display("\x1b[31mred\x1b[0m"),
        "\\x1b[31mred\\x1b[0m"
    );
    assert_eq!(
        sanitize_display("\x00\x09\x0a\x0d\x7f"),
        "\\x00\\x09\\x0a\\x0d\\x7f"
    );
    assert_eq!(sanitize_display("\u{0080}\u{009f}"), "\\xc2\\x80\\xc2\\x9f");
    assert_eq!(sanitize_display("\u{061c}"), "\\xd8\\x9c");
    assert_eq!(
        sanitize_display("\u{200e}\u{200f}"),
        "\\xe2\\x80\\x8e\\xe2\\x80\\x8f"
    );
    assert_eq!(
        sanitize_display("\u{2028}\u{2029}\u{202a}\u{202e}"),
        "\\xe2\\x80\\xa8\\xe2\\x80\\xa9\\xe2\\x80\\xaa\\xe2\\x80\\xae"
    );
    assert_eq!(
        sanitize_display("\u{2066}\u{2069}"),
        "\\xe2\\x81\\xa6\\xe2\\x81\\xa9"
    );
}

#[test]
fn code_line_expands_tabs_and_escapes_other_controls() {
    assert_eq!(
        sanitize_code_line("\tlet x = \"\x1b[31m\u{202e}\";\r"),
        "    let x = \"\\x1b[31m\\xe2\\x80\\xae\";\\x0d"
    );
    assert!(!sanitize_code_line("\t\tindented")
        .chars()
        .any(is_unsafe_display_char));
    assert_eq!(sanitize_code_line("\t\tindented"), "        indented");
}
