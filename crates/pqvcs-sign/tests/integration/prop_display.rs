//! Property 14 of the signing on-ramp (design.md, "Correctness Properties").
//! Task 5.7.

use pqvcs_sign::display::escape;
use proptest::prelude::{
    any, prop_assert, prop_assert_eq, prop_oneof, proptest, Just, ProptestConfig,
};

/// The reference unescaper, written from the rule in Requirement 10.3 and the
/// design ("Showing untrusted text"), not from `display::escape`: `\\` is a
/// backslash, `\xHH` is the byte 0xHH, and every other character stands for
/// itself. `None` for any text that rule can't produce.
fn unescape(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => match bytes.get(i + 1)? {
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'x' => {
                    let hex = std::str::from_utf8(bytes.get(i + 2..i + 4)?).ok()?;
                    if hex.bytes().any(|b| b.is_ascii_uppercase()) {
                        return None;
                    }
                    let b = u8::from_str_radix(hex, 16).ok()?;
                    // A printable byte other than `\` is never escaped.
                    if (0x20..=0x7e).contains(&b) && b != b'\\' {
                        return None;
                    }
                    out.push(b);
                    i += 4;
                }
                _ => return None,
            },
            b @ 0x20..=0x7e => {
                out.push(b);
                i += 1;
            }
            _ => return None,
        }
    }
    Some(out)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // Feature: signing-onramp, Property 14: Displayed untrusted text is safe and unambiguous
    #[test]
    fn displayed_text_is_printable_and_maps_back(
        bytes in prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..300),
            // Mostly the bytes the escaping rule treats specially.
            proptest::collection::vec(
                prop_oneof![Just(b'\\'), Just(b'x'), Just(0x1b), Just(b'\n'), Just(0x7f), any::<u8>()],
                0..64,
            ),
        ]
    ) {
        let shown = escape(&bytes);
        prop_assert!(
            shown.bytes().all(|b| (0x20..=0x7e).contains(&b)),
            "not printable ASCII: {shown:?}"
        );
        prop_assert_eq!(unescape(&shown), Some(bytes));
    }
}

#[test]
fn reference_unescaper_examples() {
    assert_eq!(unescape(r"a\\b\x0a\xff"), Some(b"a\\b\n\xff".to_vec()));
    assert_eq!(unescape(r"\x41"), None);
    assert_eq!(unescape(r"\xFF"), None);
    assert_eq!(unescape(r"\n"), None);
    assert_eq!(unescape("\\"), None);
    assert_eq!(unescape("\u{e9}"), None);
}
