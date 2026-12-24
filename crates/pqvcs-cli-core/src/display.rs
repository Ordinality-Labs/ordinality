//! Display escaping for untrusted names and descriptions (Requirement 18.3).

use std::borrow::Cow;
use std::fmt::Write as _;

/// Returns `true` when `ch` must be byte-escaped in terminal output:
/// ASCII C0 controls (`U+0000..=U+001F`), DEL (`U+007F`), C1 controls
/// (`U+0080..=U+009F`), Unicode bidirectional controls (`U+061C`, `U+200E`,
/// `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), and line/paragraph
/// separators (`U+2028`, `U+2029`).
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

/// Appends each byte in `bytes` as lowercase `\xHH`.
fn push_hex_bytes(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        // Writing to a String never fails.
        let _ = write!(out, "\\x{b:02x}");
    }
}

/// The displayed form of untrusted bytes: valid printable UTF-8 characters stay
/// as they are, except `\`, which becomes `\\`; invalid UTF-8 bytes, ASCII C0
/// controls (`0x00..=0x1f`), `0x7f`, C1 controls (`U+0080..=U+009F`), Unicode
/// bidirectional controls (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`,
/// `U+2066..=U+2069`), and line/paragraph separators (`U+2028`, `U+2029`)
/// become lowercase `\xHH` bytes. The result is safe for terminal display and
/// maps back to exactly one byte string.
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut utf8_buf = [0u8; 4];
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch == '\\' {
                out.push_str("\\\\");
            } else if is_unsafe_display_char(ch) {
                push_hex_bytes(&mut out, ch.encode_utf8(&mut utf8_buf).as_bytes());
            } else {
                out.push(ch);
            }
        }
        push_hex_bytes(&mut out, chunk.invalid());
    }
    out
}

/// Borrowing fast path for [`escape`]: returns [`Cow::Borrowed`] when `bytes`
/// is valid UTF-8 containing no backslashes or unsafe display characters,
/// avoiding per-path `String` allocations during JSON streaming.
pub fn escape_cow(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let clean = if text.is_ascii() {
            text.bytes().all(|b| matches!(b, 0x20..=0x7e) && b != b'\\')
        } else {
            !text
                .chars()
                .any(|ch| ch == '\\' || is_unsafe_display_char(ch))
        };
        if clean {
            return Cow::Borrowed(text);
        }
    }
    Cow::Owned(escape(bytes))
}

/// Printable-ASCII byte-escaping codec for internal wire/cache serialization:
/// bytes `0x20..=0x7E` stay as they are, except `\`, which becomes `\\`; every
/// other byte becomes `\xHH` (lowercase hex). The result is printable ASCII
/// only, and maps back to exactly one byte string.
pub fn escape_ascii(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => {
                // Writing to a String never fails.
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out
}

/// Decodes `bytes` as UTF-8 when valid, falling back to [`escape`] for invalid
/// UTF-8 byte strings. Used for text search/filter matching so non-ASCII UTF-8
/// queries match raw metadata while non-UTF-8 inputs remain matchable.
pub fn utf8_or_escape(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(escape(bytes)),
    }
}

/// `text` as one POSIX shell word, for commands the CLI suggests the user
/// paste. Text made only of characters with no shell meaning stays as it is;
/// anything else is wrapped in single quotes, with each `'` written as `'\''`.
pub fn shell_quote(text: &str) -> String {
    let plain = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"%+,-./:=@_".contains(&b));
    if plain {
        return text.to_owned();
    }
    format!("'{}'", text.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_examples() {
        assert_eq!(escape(b"app-1.0.tar.gz"), "app-1.0.tar.gz");
        assert_eq!(escape(b"a\\b"), "a\\\\b");
        assert_eq!(escape(b"\x1b[31m\n\x7f\xff "), "\\x1b[31m\\x0a\\x7f\\xff ");
        assert_eq!(escape("é".as_bytes()), "é");
        assert_eq!(escape("café 日本語 😀".as_bytes()), "café 日本語 😀");
        assert_eq!(escape(b"\\x41"), "\\\\x41");
        assert_eq!(escape(b""), "");
        // C1 controls, Unicode bidirectional controls, and line/paragraph separators.
        assert_eq!(
            escape("\u{0080}\u{009f}".as_bytes()),
            "\\xc2\\x80\\xc2\\x9f"
        );
        assert_eq!(escape("\u{061c}".as_bytes()), "\\xd8\\x9c");
        assert_eq!(
            escape("\u{200e}\u{200f}".as_bytes()),
            "\\xe2\\x80\\x8e\\xe2\\x80\\x8f"
        );
        assert_eq!(
            escape("\u{2028}\u{2029}\u{202a}\u{202e}".as_bytes()),
            "\\xe2\\x80\\xa8\\xe2\\x80\\xa9\\xe2\\x80\\xaa\\xe2\\x80\\xae"
        );
        assert_eq!(
            escape("\u{2066}\u{2069}".as_bytes()),
            "\\xe2\\x81\\xa6\\xe2\\x81\\xa9"
        );
    }

    #[test]
    fn escape_cow_borrows_clean_paths_and_matches_escape() {
        assert!(matches!(
            escape_cow(b"crates/pqvcs-cli/src/main.rs"),
            Cow::Borrowed("crates/pqvcs-cli/src/main.rs")
        ));
        assert!(matches!(escape_cow(b""), Cow::Borrowed("")));
        assert!(matches!(
            escape_cow("café 日本語 😀".as_bytes()),
            Cow::Borrowed("café 日本語 😀")
        ));

        for sample in [
            b"a\\b".as_slice(),
            b"\x1b[31m\n\x7f\xff ",
            b"\\x41",
            "\u{0080}\u{009f}".as_bytes(),
            "\u{061c}".as_bytes(),
            "\u{200e}\u{200f}".as_bytes(),
            "\u{2028}\u{2029}\u{202a}\u{202e}".as_bytes(),
            "\u{2066}\u{2069}".as_bytes(),
        ] {
            let cow = escape_cow(sample);
            assert!(matches!(cow, Cow::Owned(_)));
            assert_eq!(cow.as_ref(), escape(sample));
        }
    }

    #[test]
    fn escape_ascii_examples() {
        assert_eq!(escape_ascii(b"app-1.0.tar.gz"), "app-1.0.tar.gz");
        assert_eq!(escape_ascii(b"a\\b"), "a\\\\b");
        assert_eq!(
            escape_ascii(b"\x1b[31m\n\x7f\xff "),
            "\\x1b[31m\\x0a\\x7f\\xff "
        );
        assert_eq!(escape_ascii("é".as_bytes()), "\\xc3\\xa9");
        assert_eq!(escape_ascii(b""), "");
    }

    #[test]
    fn utf8_or_escape_examples() {
        assert_eq!(utf8_or_escape("café résumé".as_bytes()), "café résumé");
        assert_eq!(utf8_or_escape(b"bad\xffcaf\xc3\xa9"), "bad\\xffcafé");
    }

    #[test]
    fn shell_quote_examples() {
        assert_eq!(shell_quote("big.bin"), "big.bin");
        assert_eq!(shell_quote("dir/a-1_b.tar.gz"), "dir/a-1_b.tar.gz");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("$(touch x);`id`"), "'$(touch x);`id`'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }
}
