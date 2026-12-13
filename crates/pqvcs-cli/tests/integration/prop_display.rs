//! Property 18: Displayed untrusted text is safe and unambiguous.
//!
//! Requirements 18.3.

use pqvcs_cli::display::escape;
use proptest::prelude::*;

/// The reference unescaper: `\\` is a backslash, `\xHH` (two lowercase hex
/// digits) is one byte, any other printable ASCII byte is itself, and
/// anything else is not the output of `escape`.
fn unescape(shown: &str) -> Option<Vec<u8>> {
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

fn check(bytes: &[u8]) {
    let shown = escape(bytes);
    assert!(
        shown.bytes().all(|b| (0x20..=0x7e).contains(&b)),
        "not printable ASCII: {bytes:?}"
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
            shown.bytes().all(|b| (0x20..=0x7e).contains(&b)),
            "not printable ASCII: {:?}",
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
}

#[test]
fn text_that_looks_escaped_is_not_confused_with_a_byte() {
    assert_eq!(escape(b"\\x41"), "\\\\x41");
    assert_eq!(escape(b"A"), "A");
    assert_ne!(escape(b"\\x41"), escape(b"A"));
}
