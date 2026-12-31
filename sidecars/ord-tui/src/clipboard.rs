//! Zero-dependency OSC 52 clipboard encoder for `ord-tui`.
//!
//! Strips unsafe terminal control characters and Unicode bidirectional/separator
//! controls before base64-encoding the payload, enforces the 74,994-byte raw
//! payload cap (keeping the framed OSC 52 sequence within the 100,000-byte
//! xterm limit), and optionally wraps the sequence in tmux DCS passthrough.

use crate::sanitize::is_unsafe_display_char;

/// Maximum raw UTF-8 byte length accepted before OSC 52 base64 encoding.
///
/// 74,994 raw bytes encode to 99,992 base64 bytes, plus 8 framing bytes
/// (`ESC ] 52 ; c ;` + `BEL`) = 100,000 bytes total.
pub const MAX_OSC52_RAW_BYTES: usize = 74_994;

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `bytes` using standard RFC 4648 base64 with `=` padding.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(BASE64_TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(BASE64_TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Strips ASCII C0/C1 control characters, DEL, Unicode bidirectional controls,
/// and line/paragraph separators from `text` before clipboard encoding.
#[must_use]
pub fn sanitize_clipboard_text(text: &str) -> String {
    text.chars()
        .filter(|&ch| !is_unsafe_display_char(ch))
        .collect()
}

/// Truncates `text` to at most [`MAX_OSC52_RAW_BYTES`] bytes on a valid UTF-8
/// character boundary.
#[must_use]
pub fn truncate_for_osc52(text: &str) -> &str {
    if text.len() <= MAX_OSC52_RAW_BYTES {
        return text;
    }
    let mut end = MAX_OSC52_RAW_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Returns `true` when running inside a `tmux` session (`TMUX` env var is non-empty).
#[must_use]
pub fn in_tmux_env() -> bool {
    std::env::var_os("TMUX").is_some_and(|v| !v.is_empty())
}

/// Encodes `text` as an OSC 52 clipboard write sequence (`ESC ] 52 ; c ; <base64> BEL`).
///
/// Unsafe control characters are stripped and the raw payload is capped at
/// [`MAX_OSC52_RAW_BYTES`] bytes before base64 encoding. When `in_tmux` is `true`,
/// the sequence is wrapped in tmux DCS passthrough (`ESC P tmux ; ... ESC \`).
#[must_use]
pub fn encode_osc52(text: &str, in_tmux: bool) -> String {
    let clean = sanitize_clipboard_text(text);
    let capped = truncate_for_osc52(&clean);
    let encoded = base64_encode(capped.as_bytes());
    let osc = format!("\x1b]52;c;{encoded}\x07");
    if in_tmux {
        format!("\x1bPtmux;{}\x1b\\", osc.replace('\x1b', "\x1b\x1b"))
    } else {
        osc
    }
}
