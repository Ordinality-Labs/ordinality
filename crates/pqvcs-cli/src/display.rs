//! Display escaping for untrusted names and descriptions (Requirement 18.3).

use std::fmt::Write as _;

/// Whether `ch` is a Unicode bidirectional formatting character (UAX #9).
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

/// Whether `ch` must be escaped in single-line terminal output and rejected from
/// copy-paste shell hints: C0/C1 controls (including DEL), Unicode
/// bidirectional formatting characters, and Unicode line/paragraph separators.
fn is_unsafe_display_char(ch: char) -> bool {
    ch.is_control() || is_bidi_format(ch) || matches!(ch, '\u{2028}' | '\u{2029}')
}

fn write_hex_bytes(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        // Writing to a String never fails.
        let _ = write!(out, "\\x{b:02x}");
    }
}

/// The single-line displayed form of untrusted bytes: valid printable UTF-8
/// characters stay as they are, except `\`, which becomes `\\`; C0/C1 control
/// characters, Unicode bidirectional formatting characters, Unicode
/// line/paragraph separators, and invalid UTF-8 bytes become `\xHH` (lowercase
/// hex). The result is safe for terminal output and maps back to exactly one
/// byte string.
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut utf8_buf = [0u8; 4];
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch == '\\' {
                out.push_str("\\\\");
            } else if is_unsafe_display_char(ch) {
                write_hex_bytes(&mut out, ch.encode_utf8(&mut utf8_buf).as_bytes());
            } else {
                out.push(ch);
            }
        }
        write_hex_bytes(&mut out, chunk.invalid());
    }
    out
}

/// The multi-line displayed form of untrusted bytes (such as Git stderr or
/// `safe.directory` refusal guidance). Applies the same UTF-8 and terminal
/// safety rules as [`escape`], except `\n` is preserved and `\r\n` is
/// normalized to `\n`. Standalone `\r` and all other control or bidirectional
/// formatting characters are still escaped as `\xHH`.
pub fn escape_multiline(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut utf8_buf = [0u8; 4];
    for chunk in bytes.utf8_chunks() {
        let mut chars = chunk.valid().chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\r' && chars.peek() == Some(&'\n') {
                let _ = chars.next();
                out.push('\n');
            } else if ch == '\n' {
                out.push('\n');
            } else if ch == '\\' {
                out.push_str("\\\\");
            } else if is_unsafe_display_char(ch) {
                write_hex_bytes(&mut out, ch.encode_utf8(&mut utf8_buf).as_bytes());
            } else {
                out.push(ch);
            }
        }
        write_hex_bytes(&mut out, chunk.invalid());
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

/// `bytes` as one POSIX shell word, if it is valid UTF-8 with no control,
/// bidirectional formatting, or Unicode line-separator characters.
///
/// Returns `None` when the raw bytes cannot be pasted safely into a terminal
/// or shell command.
pub fn shell_quote_bytes(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.chars().any(is_unsafe_display_char) {
        return None;
    }
    Some(shell_quote(text))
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
        assert_eq!(escape("café 日本語 🚀".as_bytes()), "café 日本語 🚀");
        assert_eq!(
            escape("\u{0085}\u{009b}".as_bytes()),
            "\\xc2\\x85\\xc2\\x9b"
        );
        assert_eq!(escape("\u{202e}txt".as_bytes()), "\\xe2\\x80\\xaetxt");
        assert_eq!(
            escape("\u{2066}x\u{2069}".as_bytes()),
            "\\xe2\\x81\\xa6x\\xe2\\x81\\xa9"
        );
        assert_eq!(
            escape("\u{061c}\u{200e}\u{200f}".as_bytes()),
            "\\xd8\\x9c\\xe2\\x80\\x8e\\xe2\\x80\\x8f"
        );
        assert_eq!(escape(b"\xff\xc3\xa9"), "\\xffé");
        assert_eq!(escape(b""), "");
    }

    #[test]
    fn escape_multiline_preserves_normalized_newlines_and_blocks_controls() {
        assert_eq!(escape_multiline(b"line 1\nline 2"), "line 1\nline 2");
        assert_eq!(
            escape_multiline(b"line 1\r\nline 2\r\n"),
            "line 1\nline 2\n"
        );
        assert_eq!(
            escape_multiline(b"overwrite\rreal\n\x1b[31mred\n"),
            "overwrite\\x0dreal\n\\x1b[31mred\n"
        );
        assert_eq!(
            escape_multiline("café\r\na\\b\n\u{202e}spoof".as_bytes()),
            "café\na\\\\b\n\\xe2\\x80\\xaespoof"
        );
        assert_eq!(escape_multiline(b"bad\xff\nline"), "bad\\xff\nline");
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

    #[test]
    fn shell_quote_bytes_accepts_safe_utf8_and_rejects_unsafe_bytes() {
        assert_eq!(shell_quote_bytes(b"big.bin").as_deref(), Some("big.bin"));
        assert_eq!(
            shell_quote_bytes("café.bin".as_bytes()).as_deref(),
            Some("'café.bin'")
        );
        assert_eq!(
            shell_quote_bytes(b"dir\\file.bin").as_deref(),
            Some("'dir\\file.bin'")
        );
        assert_eq!(
            shell_quote_bytes(b"it's a file").as_deref(),
            Some("'it'\\''s a file'")
        );
        assert_eq!(shell_quote_bytes(b"bad\nname"), None);
        assert_eq!(shell_quote_bytes(b"bad\x1b[31m"), None);
        assert_eq!(shell_quote_bytes("bad\u{0085}name".as_bytes()), None);
        assert_eq!(shell_quote_bytes("bad\u{202e}name".as_bytes()), None);
        assert_eq!(shell_quote_bytes(b"bad\xffname"), None);
    }
}
