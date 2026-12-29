//! Display escaping for untrusted names and descriptions (Requirement 18.3).

use std::borrow::Cow;
use std::fmt::Write as _;

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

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

fn escape_with(bytes: &[u8], preserve_tabs: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut utf8_buf = [0u8; 4];
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch == '\\' {
                out.push_str("\\\\");
            } else if preserve_tabs && ch == '\t' {
                out.push('\t');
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

/// The displayed form of untrusted bytes: valid printable UTF-8 characters stay
/// as they are, except `\`, which becomes `\\`; invalid UTF-8 bytes, ASCII C0
/// controls (`0x00..=0x1f`), `0x7f`, C1 controls (`U+0080..=U+009F`), Unicode
/// bidirectional controls (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`,
/// `U+2066..=U+2069`), and line/paragraph separators (`U+2028`, `U+2029`)
/// become lowercase `\xHH` bytes. The result is safe for terminal display and
/// maps back to exactly one byte string.
pub fn escape(bytes: &[u8]) -> String {
    escape_with(bytes, false)
}

/// Like [`escape`], but keeps ASCII horizontal tab (`\t`, `0x09`) literal so
/// indented diff hunks preserve tab indentation while still neutralizing
/// terminal escape sequences, other control bytes, Unicode bidirectional
/// overrides, and invalid UTF-8 bytes.
pub fn escape_preserving_tabs(bytes: &[u8]) -> String {
    escape_with(bytes, true)
}

/// Returns the terminal column display width of `text` according to Unicode
/// Standard Annex #11.
pub fn display_width(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

/// Right-pads `text` with ASCII spaces so its terminal display width is at
/// least `target_width` columns. Uses saturating subtraction when `text` is
/// already at least `target_width` columns wide.
pub fn pad_right_display_width(text: &str, target_width: usize) -> String {
    let pad = target_width.saturating_sub(display_width(text));
    if pad == 0 {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len().saturating_add(pad));
    out.push_str(text);
    for _ in 0..pad {
        out.push(' ');
    }
    out
}

/// Truncates `text` so its terminal display width does not exceed `max_width`
/// columns, returning the truncated prefix and its display width.
///
/// Zero-width combining marks following an accepted character stay attached
/// while the overall display width remains within `max_width`; wide characters
/// (such as CJK ideographs or emoji) that would exceed `max_width` stop
/// truncation before that character.
pub fn truncate_display_width(text: &str, max_width: usize) -> (&str, usize) {
    if max_width == 0 {
        return ("", 0);
    }
    let full_width = display_width(text);
    if full_width <= max_width {
        return (text, full_width);
    }
    let mut width = 0usize;
    let mut end = 0usize;
    for (idx, ch) in text.char_indices() {
        let ch_w = UnicodeWidthChar::width(ch).unwrap_or(0);
        let next = width.saturating_add(ch_w);
        if next > max_width {
            break;
        }
        width = next;
        end = idx.saturating_add(ch.len_utf8());
    }
    let mut slice = text.get(..end).unwrap_or("");
    let mut actual_width = display_width(slice);
    while actual_width > max_width {
        let Some((last_idx, _)) = slice.char_indices().next_back() else {
            return ("", 0);
        };
        slice = slice.get(..last_idx).unwrap_or("");
        actual_width = display_width(slice);
    }
    (slice, actual_width)
}

/// Splits `text` into contiguous slices whose terminal display widths each fit
/// within `max_width` columns, returning `(chunk, display_width)` pairs.
///
/// Multi-byte UTF-8 characters, zero-width combining marks, and wide CJK or
/// emoji glyphs are never split mid-character. Returns `[("", 0)]` when `text`
/// is empty or `max_width == 0`. When `max_width > 0`, concatenating the
/// returned chunk slices reproduces `text` verbatim.
pub fn wrap_display_width(text: &str, max_width: usize) -> Vec<(&str, usize)> {
    if text.is_empty() || max_width == 0 {
        return vec![("", 0)];
    }
    let full_width = display_width(text);
    if full_width <= max_width {
        return vec![(text, full_width)];
    }

    let mut chunks = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (chunk, width) = truncate_display_width(rest, max_width);
        if !chunk.is_empty() {
            chunks.push((chunk, width));
            rest = rest.get(chunk.len()..).unwrap_or("");
            continue;
        }
        // Progress fallback when a single wide glyph exceeds `max_width`
        // (for example, a 2-column character at `max_width == 1`): consume
        // that character plus any trailing zero-width combining marks.
        let mut iter = rest.char_indices();
        let Some((_, first_ch)) = iter.next() else {
            break;
        };
        let mut end = first_ch.len_utf8();
        for (idx, ch) in iter {
            if UnicodeWidthChar::width(ch).unwrap_or(0) == 0 {
                end = idx.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        }
        let forced = rest.get(..end).unwrap_or(rest);
        chunks.push((forced, display_width(forced)));
        rest = rest.get(forced.len()..).unwrap_or("");
    }
    chunks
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

/// Escapes unsafe terminal control characters in `text` (ASCII C0/DEL, C1,
/// Unicode bidirectional controls, and line/paragraph separators) as lowercase
/// `\xHH` bytes while preserving printable characters and existing backslashes.
pub(crate) fn escape_controls(text: &str) -> String {
    if !text.chars().any(is_unsafe_display_char) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut utf8_buf = [0u8; 4];
    for ch in text.chars() {
        if is_unsafe_display_char(ch) {
            push_hex_bytes(&mut out, ch.encode_utf8(&mut utf8_buf).as_bytes());
        } else {
            out.push(ch);
        }
    }
    out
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
    use super::{escape, escape_ascii, escape_cow, pad_right_display_width, shell_quote, Cow};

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
        // `escape` still hex-escapes horizontal tabs.
        assert_eq!(escape(b"a\tb"), "a\\x09b");
    }

    #[test]
    fn escape_preserving_tabs_examples() {
        assert_eq!(
            super::escape_preserving_tabs(b"\tindented\tline"),
            "\tindented\tline"
        );
        assert_eq!(
            super::escape_preserving_tabs(b"\t\x1b[31mred\x1b[0m\r\n\\x\xff"),
            "\t\\x1b[31mred\\x1b[0m\\x0d\\x0a\\\\x\\xff"
        );
        assert_eq!(
            super::escape_preserving_tabs("café\t日本語\u{202e}rtl".as_bytes()),
            "café\t日本語\\xe2\\x80\\xaertl"
        );
    }

    #[test]
    fn display_width_and_padding_handle_multibyte_combining_and_cjk() {
        assert_eq!(super::display_width("abc"), 3);
        assert_eq!(super::display_width("café"), 4);
        assert_eq!(super::display_width("e\u{0301}"), 1);
        assert_eq!(super::display_width("日本語"), 6);
        assert_eq!(pad_right_display_width("abc", 6), "abc   ");
        assert_eq!(pad_right_display_width("café", 6), "café  ");
        assert_eq!(pad_right_display_width("e\u{0301}", 4), "e\u{0301}   ");
        assert_eq!(pad_right_display_width("日本語", 8), "日本語  ");
        // Target narrower than text width uses saturating subtraction (no panic, no truncation).
        assert_eq!(pad_right_display_width("日本語", 4), "日本語");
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
        use super::utf8_or_escape;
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
