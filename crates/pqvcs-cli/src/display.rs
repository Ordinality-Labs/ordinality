//! Display escaping for untrusted names and descriptions (Requirement 18.3).

use std::fmt::Write as _;

/// Whether `ch` is a Unicode bidirectional formatting control that could spoof
/// terminal display order.
fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn push_hex_bytes(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        // Writing to a String never fails.
        let _ = write!(out, "\\x{b:02x}");
    }
}

/// The displayed form of untrusted bytes: printable UTF-8 characters stay as
/// they are, except `\`, which becomes `\\`; C0/C1 controls, Unicode
/// bidirectional control characters, and invalid UTF-8 bytes become lowercase
/// `\xHH` byte escapes. The result is safe for terminals and maps back to
/// exactly one byte string.
///
/// `shortcut: a copy of pqvcs-sign's display::escape; move both into one crate if a third user appears.`
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut utf8_buf = [0u8; 4];
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch == '\\' {
                out.push_str("\\\\");
            } else if ch.is_control() || is_bidi_control(ch) {
                let encoded = ch.encode_utf8(&mut utf8_buf);
                push_hex_bytes(&mut out, encoded.as_bytes());
            } else {
                out.push(ch);
            }
        }
        push_hex_bytes(&mut out, chunk.invalid());
    }
    out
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
        assert_eq!(escape("日本語🎉".as_bytes()), "日本語🎉");
        // C1 control (U+0085 NEXT LINE = 0xc2 0x85)
        assert_eq!(escape("\u{0085}".as_bytes()), "\\xc2\\x85");
        // Bidi controls (U+061C, U+200E, U+202E, U+2066)
        assert_eq!(escape("\u{061c}".as_bytes()), "\\xd8\\x9c");
        assert_eq!(escape("\u{200e}".as_bytes()), "\\xe2\\x80\\x8e");
        assert_eq!(escape("\u{202e}".as_bytes()), "\\xe2\\x80\\xae");
        assert_eq!(escape("\u{2066}".as_bytes()), "\\xe2\\x81\\xa6");
        assert_eq!(escape(b""), "");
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
