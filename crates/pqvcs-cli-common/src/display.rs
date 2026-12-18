//! Display escaping, shell quoting, and aligned key-value table formatting.

use std::fmt::Write as _;
use std::path::Path;

/// The displayed form of untrusted bytes: bytes 0x20 to 0x7E stay as they
/// are, except `\`, which becomes `\\`; every other byte becomes `\xHH`
/// (lowercase hex). The result is printable ASCII only, and maps back to
/// exactly one byte string.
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

/// The displayed form of a filesystem path, routing its raw encoded bytes
/// through [`escape`] so terminal control sequences and non-ASCII bytes are
/// never written raw to diagnostics.
pub fn escape_path(path: &Path) -> String {
    escape(path.as_os_str().as_encoded_bytes())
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

/// Formats `(label, value)` pairs as aligned colon-delimited rows, one per
/// line, each terminated by `\n`.
///
/// Labels are padded with spaces after `:` so every value starts in the same
/// column (one space past the widest label's colon).
pub fn format_kv_table<V: AsRef<str>>(rows: &[(&str, V)]) -> String {
    let max_label = rows.iter().map(|(label, _)| label.len()).max().unwrap_or(0);
    let mut out = String::new();
    for (label, value) in rows {
        let pad = max_label.saturating_sub(label.len()).saturating_add(1);
        let _ = writeln!(out, "{label}:{}{}", " ".repeat(pad), value.as_ref());
    }
    out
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
    fn escape_path_escapes_control_bytes() {
        let path = Path::new("dir/evil\x1b[31m\nfile");
        assert_eq!(escape_path(path), "dir/evil\\x1b[31m\\x0afile");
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
    fn kv_table_aligns_title_case_colon_rows() {
        let rendered = format_kv_table(&[
            ("Key_ID", "abcd"),
            ("Profile", "default"),
            ("Algorithm", "id-MLDSA87-ECDSA-P384-SHA512"),
            ("Key store", "/tmp/keys"),
        ]);
        assert_eq!(
            rendered,
            "Key_ID:    abcd\n\
             Profile:   default\n\
             Algorithm: id-MLDSA87-ECDSA-P384-SHA512\n\
             Key store: /tmp/keys\n"
        );
    }

    #[test]
    fn kv_table_empty_is_empty() {
        let empty: &[(&str, &str)] = &[];
        assert_eq!(format_kv_table(empty), "");
    }
}
