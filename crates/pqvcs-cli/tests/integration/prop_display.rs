//! Property 18: Displayed untrusted text is safe and unambiguous.
//!
//! Requirements 18.3.

use pqvcs_cli::display::{escape, escape_ascii};
use proptest::prelude::*;

fn is_unsafe_display_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001f}'
            | '\u{007f}'..='\u{009f}'
            | '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// The reference printable-ASCII unescaper for `escape_ascii`: `\\` is a
/// backslash, `\xHH` (two lowercase hex digits) is one byte, any other
/// printable ASCII byte is itself, and anything else is not the output of
/// `escape_ascii`.
fn unescape_ascii(shown: &str) -> Option<Vec<u8>> {
    let b = shown.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => match b.get(i + 1) {
                Some(b'\\') => {
                    out.push(b'\\');
                    i += 2;
                }
                Some(b'x') => {
                    let hex = shown.get(i + 2..i + 4)?;
                    if !hex.bytes().all(|d| matches!(d, b'0'..=b'9' | b'a'..=b'f')) {
                        return None;
                    }
                    out.push(u8::from_str_radix(hex, 16).ok()?);
                    i += 4;
                }
                _ => return None,
            },
            0x20..=0x7e => {
                out.push(b[i]);
                i += 1;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// The reference UTF-8-preserving unescaper for `escape`: `\\` is a backslash,
/// `\xHH` (two lowercase hex digits) is one byte, any other safe Unicode
/// scalar value encodes to its UTF-8 bytes, and any unsafe control/bidi
/// character is rejected.
fn unescape_utf8(shown: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut chars = shown.chars();
    let mut utf8_buf = [0u8; 4];
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '\\' => out.push(b'\\'),
                'x' => {
                    let hi = chars.next()?;
                    let lo = chars.next()?;
                    if !matches!(hi, '0'..='9' | 'a'..='f') || !matches!(lo, '0'..='9' | 'a'..='f')
                    {
                        return None;
                    }
                    let hex = [hi as u8, lo as u8];
                    let text = std::str::from_utf8(&hex).ok()?;
                    out.push(u8::from_str_radix(text, 16).ok()?);
                }
                _ => return None,
            }
        } else if is_unsafe_display_char(ch) {
            return None;
        } else {
            out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
        }
    }
    Some(out)
}

fn check_ascii(bytes: &[u8]) {
    let shown = escape_ascii(bytes);
    assert!(
        shown.bytes().all(|b| (0x20..=0x7e).contains(&b)),
        "not printable ASCII: {bytes:?}"
    );
    assert_eq!(
        unescape_ascii(&shown).as_deref(),
        Some(bytes),
        "{bytes:?} shown as {shown}"
    );
}

fn check_utf8(bytes: &[u8]) {
    let shown = escape(bytes);
    assert!(
        shown.chars().all(|ch| !is_unsafe_display_char(ch)),
        "unsafe display char in {shown:?} for {bytes:?}"
    );
    assert_eq!(
        unescape_utf8(&shown).as_deref(),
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
    ProptestConfig::with_cases(pqvcs_cli_test_support::common::cases(256))
}

proptest! {
    #![proptest_config(display_config())]

    // Feature: m2-local-daily-driver, Property 18: Displayed untrusted text is safe and unambiguous
    #[test]
    fn ascii_escaped_text_is_printable_and_reversible(bytes in prop::collection::vec(byte(), 0..65)) {
        let shown = escape_ascii(&bytes);
        prop_assert!(
            shown.bytes().all(|b| (0x20..=0x7e).contains(&b)),
            "not printable ASCII: {:?}",
            bytes
        );
        let roundtrip = unescape_ascii(&shown);
        prop_assert_eq!(
            roundtrip.as_deref(),
            Some(bytes.as_slice()),
            "{:?} shown as {}",
            bytes,
            shown
        );
    }

    // Feature: m2-local-daily-driver, Property 18: Displayed untrusted text is safe and unambiguous
    #[test]
    fn displayed_text_is_safe_utf8_and_reversible(bytes in prop::collection::vec(byte(), 0..65)) {
        let shown = escape(&bytes);
        prop_assert!(
            shown.chars().all(|ch| !is_unsafe_display_char(ch)),
            "unsafe display char for {:?}: {:?}",
            bytes,
            shown
        );
        let roundtrip = unescape_utf8(&shown);
        prop_assert_eq!(
            roundtrip.as_deref(),
            Some(bytes.as_slice()),
            "{:?} shown as {}",
            bytes,
            shown
        );
    }

    #[test]
    fn valid_unicode_strings_are_safe_and_reversible(text in ".*") {
        let bytes = text.as_bytes();
        let shown = escape(bytes);
        prop_assert!(
            shown.chars().all(|ch| !is_unsafe_display_char(ch)),
            "unsafe display char for {:?}: {:?}",
            text,
            shown
        );
        let roundtrip = unescape_utf8(&shown);
        prop_assert_eq!(roundtrip.as_deref(), Some(bytes));
    }
}

/// Every one-byte and two-byte string, which covers every escape sequence
/// followed by every other byte.
#[test]
fn every_short_string_is_reversible() {
    for a in 0..=255u8 {
        check_ascii(&[a]);
        check_utf8(&[a]);
        for b in 0..=255u8 {
            check_ascii(&[a, b]);
            check_utf8(&[a, b]);
        }
    }
    check_ascii(b"");
    check_utf8(b"");
    let mixed = "é\u{1F600}\u{202e}\u{0085}\u{2028}\u{2066}日本語".as_bytes();
    check_ascii(mixed);
    check_utf8(mixed);
}

#[test]
fn text_that_looks_escaped_is_not_confused_with_a_byte() {
    assert_eq!(escape(b"\\x41"), "\\\\x41");
    assert_eq!(escape(b"A"), "A");
    assert_ne!(escape(b"\\x41"), escape(b"A"));
    assert_eq!(escape_ascii(b"\\x41"), "\\\\x41");
    assert_eq!(escape_ascii(b"A"), "A");
    assert_ne!(escape_ascii(b"\\x41"), escape_ascii(b"A"));
    assert_eq!(escape("café 日本語".as_bytes()), "café 日本語");
    assert_eq!(escape("\u{202e}".as_bytes()), "\\xe2\\x80\\xae");
}
