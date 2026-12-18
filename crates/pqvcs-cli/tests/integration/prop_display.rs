//! Property 18: Displayed untrusted text is safe and unambiguous.
//!
//! Requirements 18.3.

use pqvcs_cli::display::{escape, escape_multiline, shell_quote_bytes};
use proptest::prelude::*;

fn is_bidi_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn is_safe_single_line_char(ch: char) -> bool {
    !ch.is_control() && !is_bidi_format(ch) && !matches!(ch, '\u{2028}' | '\u{2029}')
}

/// The reference unescaper: `\\` is a backslash, `\xHH` (two lowercase hex
/// digits) is one byte, any other safe UTF-8 character encodes back to its
/// UTF-8 bytes, and anything else is not the output of `escape`.
fn unescape(shown: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(shown.len());
    let mut chars = shown.chars();
    let mut utf8_buf = [0u8; 4];
    while let Some(ch) = chars.next() {
        if !is_safe_single_line_char(ch) {
            return None;
        }
        if ch == '\\' {
            match chars.next()? {
                '\\' => out.push(b'\\'),
                'x' => {
                    let h = chars.next()?;
                    let l = chars.next()?;
                    if !matches!(h, '0'..='9' | 'a'..='f') || !matches!(l, '0'..='9' | 'a'..='f') {
                        return None;
                    }
                    let hex = [h as u8, l as u8];
                    let hex_str = std::str::from_utf8(&hex).ok()?;
                    out.push(u8::from_str_radix(hex_str, 16).ok()?);
                }
                _ => return None,
            }
        } else {
            out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
        }
    }
    Some(out)
}

fn check(bytes: &[u8]) {
    let shown = escape(bytes);
    assert!(
        shown.chars().all(is_safe_single_line_char),
        "unsafe display character in {shown:?} for {bytes:?}"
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
        1 => prop::sample::select(vec![0u8, 0x1b, b'\n', b'\r', 0x7f, 0x80, 0x9b, 0xff, 0xc3, 0xa9, 0xe2, 0x80, 0xae]),
    ]
}

fn display_config() -> ProptestConfig {
    ProptestConfig::with_cases(crate::common::cases(256))
}

proptest! {
    #![proptest_config(display_config())]

    // Feature: m2-local-daily-driver, Property 18: Displayed untrusted text is safe and unambiguous
    #[test]
    fn displayed_text_is_safe_and_reversible(bytes in prop::collection::vec(byte(), 0..65)) {
        let shown = escape(&bytes);
        prop_assert!(
            shown.chars().all(is_safe_single_line_char),
            "unsafe display character in {:?} for {:?}",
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
    fn multiline_displayed_text_allows_only_normalized_newlines(bytes in prop::collection::vec(byte(), 0..65)) {
        let shown = escape_multiline(&bytes);
        prop_assert!(
            shown.chars().all(|ch| ch == '\n' || is_safe_single_line_char(ch)),
            "unsafe multiline character in {:?} for {:?}",
            shown,
            bytes
        );
        prop_assert!(!shown.contains('\r'), "unnormalized CR in {:?}", shown);
    }

    #[test]
    fn shell_quote_bytes_returns_safe_single_line_text_or_none(bytes in prop::collection::vec(byte(), 0..65)) {
        if let Some(quoted) = shell_quote_bytes(&bytes) {
            prop_assert!(
                quoted.chars().all(is_safe_single_line_char),
                "unsafe shell-quoted text {:?} for {:?}",
                quoted,
                bytes
            );
            prop_assert!(std::str::from_utf8(&bytes).is_ok());
        }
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
    check("café\u{0085}\u{2066}rtl\u{2069}\u{200e}\u{200f}\u{061c}".as_bytes());
}

#[test]
fn text_that_looks_escaped_is_not_confused_with_a_byte() {
    assert_eq!(escape(b"\\x41"), "\\\\x41");
    assert_eq!(escape(b"A"), "A");
    assert_ne!(escape(b"\\x41"), escape(b"A"));
    assert_eq!(escape("é".as_bytes()), "é");
    assert_eq!(escape(b"\\xc3\\xa9"), "\\\\xc3\\\\xa9");
    assert_ne!(escape("é".as_bytes()), escape(b"\\xc3\\xa9"));
}
