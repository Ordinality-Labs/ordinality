//! Terminal display sanitization for untrusted repository strings in `ord-tui`.
//!
//! Neutralizes ASCII C0 controls (`U+0000..=U+001F`), DEL (`U+007F`), C1
//! controls (`U+0080..=U+009F`), Unicode bidirectional controls (`U+061C`,
//! `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), and
//! line/paragraph separators (`U+2028`, `U+2029`) before passing strings to
//! Ratatui widgets.

use std::borrow::Cow;
use std::fmt::Write as _;

/// Fixed-width spaces used to expand horizontal tabs (`\t`) in diff and blame
/// code views so Ratatui cell columns stay aligned.
const TAB_SPACES: &str = "    ";

/// Returns `true` when `ch` must be neutralized in terminal output:
/// ASCII C0 controls (`U+0000..=U+001F`), DEL (`U+007F`), C1 controls
/// (`U+0080..=U+009F`), Unicode bidirectional controls (`U+061C`, `U+200E`,
/// `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), and line/paragraph
/// separators (`U+2028`, `U+2029`).
#[must_use]
pub fn is_unsafe_display_char(ch: char) -> bool {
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

fn is_clean_display(text: &str) -> bool {
    if text.is_ascii() {
        text.bytes().all(|b| matches!(b, 0x20..=0x7e))
    } else {
        !text.chars().any(is_unsafe_display_char)
    }
}

fn push_hex_bytes(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        // Writing to a String never fails.
        let _ = write!(out, "\\x{b:02x}");
    }
}

fn sanitize_with(text: &str, expand_tabs: bool) -> Cow<'_, str> {
    if is_clean_display(text) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut utf8_buf = [0u8; 4];
    for ch in text.chars() {
        if expand_tabs && ch == '\t' {
            out.push_str(TAB_SPACES);
        } else if is_unsafe_display_char(ch) {
            push_hex_bytes(&mut out, ch.encode_utf8(&mut utf8_buf).as_bytes());
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

/// Escapes unsafe terminal control characters, Unicode bidirectional overrides,
/// and line/paragraph separators in `text` as lowercase `\xHH` UTF-8 bytes.
///
/// Uses a `Cow::Borrowed` fast path so clean ASCII and printable UTF-8 strings
/// incur no heap allocation.
#[must_use]
pub fn sanitize_display(text: &str) -> Cow<'_, str> {
    sanitize_with(text, false)
}

/// Like [`sanitize_display`], but expands horizontal tabs (`\t`) to fixed
/// spaces (`"    "`) for diff and blame code views while still hex-escaping
/// all other control characters, Unicode bidirectional controls, and
/// line/paragraph separators.
#[must_use]
pub fn sanitize_code_line(text: &str) -> Cow<'_, str> {
    sanitize_with(text, true)
}

#[cfg(test)]
#[path = "sanitize_tests.rs"]
mod tests;
