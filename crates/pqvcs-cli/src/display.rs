//! Display escaping for untrusted names and descriptions (Requirement 18.3).

use std::fmt::Write as _;

use pqvcs_kernel::history::ChangeId;

use crate::wc::checkout::CheckoutReport;

/// Number of `Change_ID` characters shown in rescue summaries and status output.
pub const CHANGE_PREFIX_CHARS: usize = 8;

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

/// The short `Change_ID` prefix shown in rescue summaries and status output.
pub fn change_prefix(id: &ChangeId) -> String {
    id.render().chars().take(CHANGE_PREFIX_CHARS).collect()
}

/// Formats a single rescue summary line (without a trailing newline) with
/// singular/plural file count and an inline `ord restore --from` hint.
pub fn format_rescue_summary(count: usize, change: &ChangeId) -> String {
    let prefix = change_prefix(change);
    let noun = if count == 1 { "file" } else { "files" };
    format!(
        "rescued {count} {noun} into {prefix}; restore with: ord restore --from {prefix} <path>"
    )
}

/// Formats a [`CheckoutReport`] into newline-terminated lines for rescued,
/// unmaterialized, and pending paths.
pub fn format_checkout_report(report: &CheckoutReport) -> String {
    let mut out = String::new();
    for rescue in &report.rescues {
        out.push_str(&format_rescue_summary(rescue.paths.len(), &rescue.change));
        out.push('\n');
    }
    for path in &report.unmaterialized {
        out.push_str("unmaterialized ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    for path in &report.pending {
        out.push_str("pending ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

    use super::*;
    use crate::wc::checkout::Rescue;

    #[test]
    fn escape_examples() {
        assert_eq!(escape(b"app-1.0.tar.gz"), "app-1.0.tar.gz");
        assert_eq!(escape(b"a\\b"), "a\\\\b");
        assert_eq!(escape(b"\x1b[31m\n\x7f\xff "), "\\x1b[31m\\x0a\\x7f\\xff ");
        assert_eq!(escape("é".as_bytes()), "\\xc3\\xa9");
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

    #[test]
    fn format_rescue_summary_pluralizes_and_includes_restore_hint() {
        let id = ChangeId([0x00; 16]);
        let prefix = change_prefix(&id);
        assert_eq!(
            format_rescue_summary(1, &id),
            format!(
                "rescued 1 file into {prefix}; restore with: ord restore --from {prefix} <path>"
            )
        );
        assert_eq!(
            format_rescue_summary(2, &id),
            format!(
                "rescued 2 files into {prefix}; restore with: ord restore --from {prefix} <path>"
            )
        );
        assert_eq!(
            format_rescue_summary(0, &id),
            format!(
                "rescued 0 files into {prefix}; restore with: ord restore --from {prefix} <path>"
            )
        );
    }

    #[test]
    fn format_checkout_report_renders_rescues_unmaterialized_and_pending() {
        let id_one = ChangeId([0x01; 16]);
        let id_two = ChangeId([0x02; 16]);
        let dummy = ObjectId::of_encoded(HashAlgorithm::Sha384, b"dummy");
        let report = CheckoutReport {
            rescued: vec![dummy.clone(), dummy.clone()],
            unmaterialized: vec![b"bad\npath".to_vec()],
            pending: vec![b"locked.txt".to_vec()],
            written: Vec::new(),
            removed: Vec::new(),
            rescues: vec![
                Rescue {
                    op: dummy.clone(),
                    revision: dummy.clone(),
                    change: id_one,
                    paths: vec![b"a.txt".to_vec()],
                },
                Rescue {
                    op: dummy.clone(),
                    revision: dummy,
                    change: id_two,
                    paths: vec![b"b.txt".to_vec(), b"c.txt".to_vec()],
                },
            ],
            ..CheckoutReport::default()
        };
        let rendered = format_checkout_report(&report);
        let p1 = change_prefix(&id_one);
        let p2 = change_prefix(&id_two);
        assert_eq!(
            rendered,
            format!(
                "rescued 1 file into {p1}; restore with: ord restore --from {p1} <path>\n\
                 rescued 2 files into {p2}; restore with: ord restore --from {p2} <path>\n\
                 unmaterialized bad\\x0apath\n\
                 pending locked.txt\n"
            )
        );
    }
}
