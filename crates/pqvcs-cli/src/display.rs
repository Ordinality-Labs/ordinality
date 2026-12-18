//! Display escaping for untrusted names and descriptions (Requirement 18.3).

use std::fmt::Write as _;

/// The displayed form of untrusted bytes: bytes 0x20 to 0x7E stay as they
/// are, except `\`, which becomes `\\`; every other byte becomes `\xHH`
/// (lowercase hex). The result is printable ASCII only, and maps back to
/// exactly one byte string.
///
/// `shortcut: a copy of pqvcs-sign's display::escape; move both into one crate if a third user appears.`
pub fn escape(bytes: &[u8]) -> String {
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

/// The first line of `bytes`, stripping a trailing `\r` if the line ends in
/// `\r\n`. Used for single-line description summaries while the full bytes
/// remain stored in `Change.description`.
pub fn first_line(bytes: &[u8]) -> &[u8] {
    let line = match bytes.iter().position(|&b| b == b'\n') {
        Some(pos) => bytes.get(..pos).unwrap_or(bytes),
        None => bytes,
    };
    line.strip_suffix(b"\r").unwrap_or(line)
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
        assert_eq!(escape("é".as_bytes()), "\\xc3\\xa9");
        assert_eq!(escape(b""), "");
    }

    #[test]
    fn first_line_examples() {
        assert_eq!(first_line(b""), b"");
        assert_eq!(first_line(b"single line"), b"single line");
        assert_eq!(first_line(b"subject\n\nbody line"), b"subject");
        assert_eq!(first_line(b"subject\r\nbody"), b"subject");
        assert_eq!(first_line(b"\nsecond"), b"");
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
