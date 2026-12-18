//! Property 18: Displayed untrusted text is safe and unambiguous.
//!
//! Requirements 18.3.

use pqvcs_cli::display::escape;
use proptest::prelude::*;

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_safe_terminal_char(ch: char) -> bool {
    !ch.is_control() && !is_bidi_control(ch)
}

/// The reference unescaper: `\\` is a backslash, `\xHH` (two lowercase hex
/// digits) is one byte, any other safe printable UTF-8 character is its UTF-8
/// bytes, and anything else is not the output of `escape`.
fn unescape(shown: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut chars = shown.chars();
    let mut utf8_buf = [0u8; 4];
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '\\' => out.push(b'\\'),
                'x' => {
                    let h = chars.next()?;
                    let l = chars.next()?;
                    if !(h.is_ascii_digit() || matches!(h, 'a'..='f'))
                        || !(l.is_ascii_digit() || matches!(l, 'a'..='f'))
                    {
                        return None;
                    }
                    let mut hex = String::with_capacity(2);
                    hex.push(h);
                    hex.push(l);
                    out.push(u8::from_str_radix(&hex, 16).ok()?);
                }
                _ => return None,
            }
        } else if is_safe_terminal_char(ch) {
            out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
        } else {
            return None;
        }
    }
    Some(out)
}

fn check(bytes: &[u8]) {
    let shown = escape(bytes);
    assert!(
        shown.chars().all(is_safe_terminal_char),
        "unsafe terminal character in {shown:?} for {bytes:?}"
    );
    assert_eq!(
        unescape(&shown).as_deref(),
        Some(bytes),
        "{bytes:?} shown as {shown}"
    );
}

/// A byte shaped like the interesting inputs of the old generator: escape-like
/// text, any byte, printable ASCII, or bytes that need escaping.
fn byte() -> impl Strategy<Value = u8> {
    prop_oneof![
        1 => prop::sample::select(b"\\x0123456789abcdefABCDEF".to_vec()),
        1 => any::<u8>(),
        1 => 0x20u8..=0x7e,
        1 => prop::sample::select(vec![0u8, 0x1b, b'\n', b'\r', 0x7f, 0x80, 0xff, 0xc3, 0xa9]),
    ]
}

fn display_config() -> ProptestConfig {
    ProptestConfig::with_cases(crate::common::cases(256))
}

proptest! {
    #![proptest_config(display_config())]

    // Feature: m2-local-daily-driver, Property 18: Displayed untrusted text is safe and unambiguous
    #[test]
    fn displayed_text_is_printable_and_reversible(bytes in prop::collection::vec(byte(), 0..65)) {
        let shown = escape(&bytes);
        prop_assert!(
            shown.chars().all(is_safe_terminal_char),
            "unsafe terminal character in {:?} for {:?}",
            shown,
            bytes
        );
        let roundtrip = unescape(&shown);
        prop_assert_eq!(
            roundtrip.as_deref(),
            Some(bytes.as_slice()),
            "{:?} shown as {}",
            bytes,
            shown
        );
    }

    #[test]
    fn displayed_utf8_text_is_safe_and_reversible(text in ".{0,64}") {
        let bytes = text.as_bytes();
        let shown = escape(bytes);
        prop_assert!(
            shown.chars().all(is_safe_terminal_char),
            "unsafe terminal character in {:?} for {:?}",
            shown,
            text
        );
        let roundtrip = unescape(&shown);
        prop_assert_eq!(roundtrip.as_deref(), Some(bytes));
    }
}

/// Every one-byte and two-byte string, which covers every escape sequence
/// followed by every other byte.
#[test]
fn every_short_string_is_reversible() {
    for a in 0..=255u8 {
        check(&[a]);
        for b in 0..=255u8 {
            check(&[a, b]);
        }
    }
    check(b"");
    check("é\u{1F600}\u{202e}".as_bytes());
    assert_eq!(
        escape("é\u{1F600}\u{202e}".as_bytes()),
        "é😀\\xe2\\x80\\xae"
    );
}

#[test]
fn text_that_looks_escaped_is_not_confused_with_a_byte() {
    assert_eq!(escape(b"\\x41"), "\\\\x41");
    assert_eq!(escape(b"A"), "A");
    assert_ne!(escape(b"\\x41"), escape(b"A"));
}
