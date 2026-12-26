//! `pqvcs-path-guard`: zero-I/O, zero-crypto portable path-segment guards shared
//! across kernel, CLI, and server crates.
//!
//! Provides the canonical repository-alias, HFS+ ignorable-codepoint alias,
//! Unicode simple-uppercase folding, and Windows reserved device-name checks
//! without adding I/O or cryptographic dependencies.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::wildcard_imports
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

/// Windows device names without a port digit. `COM` and `LPT` take one more
/// character: `0` to `9`, or the superscripts `¹`, `²`, `³` (U+00B9, U+00B2,
/// U+00B3).
const DEVICE_NAMES: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

/// Folds each character to its Unicode simple uppercase: the character's
/// `to_uppercase` when that is exactly one character, otherwise the character
/// itself. `ı` becomes `I`, so `.gıt` folds to `.GIT`.
///
/// `shortcut: not NTFS's upcase table; upgrade if a real clash slips through.`
pub fn fold(s: &str) -> String {
    s.chars()
        .map(|c| {
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

/// Whether `name` is an alias of `.ord` or `.git` after stripping any NTFS
/// stream suffix starting at the first `:`, removing trailing ASCII spaces and
/// dots, and folding with [`fold`] (ASCII uppercase when `name` is not valid
/// UTF-8).
///
/// Detects `.ORD`, `.GIT`, `ORD~<digits>`, and `GIT~<digits>` where `<digits>`
/// is one or more ASCII digits.
pub fn is_repository_alias(name: &[u8]) -> bool {
    let base = name.split(|&b| b == b':').next().unwrap_or_default();
    let end = base
        .iter()
        .rposition(|&b| b != b' ' && b != b'.')
        .map_or(0, |p| p.saturating_add(1));
    let trimmed = base.get(..end).unwrap_or_default();
    let folded = match std::str::from_utf8(trimmed) {
        Ok(s) => fold(s).into_bytes(),
        Err(_) => trimmed.to_ascii_uppercase(),
    };
    let short_name = |stem: &[u8]| {
        folded
            .strip_prefix(stem)
            .is_some_and(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit))
    };
    folded == b".ORD" || folded == b".GIT" || short_name(b"ORD~") || short_name(b"GIT~")
}

/// Returns whether `c` is ignored by HFS+ `FastUnicodeCompare`.
fn is_hfs_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{0001}'..='\u{0008}'
            | '\u{000e}'..='\u{001f}'
            | '\u{007f}'
            | '\u{200c}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{206a}'..='\u{206f}'
            | '\u{feff}'
    )
}

/// Returns whether `name` folds to `.ORD` or `.GIT` under HFS+
/// `FastUnicodeCompare` ignorable-codepoint and case-folding rules.
pub fn is_hfs_repository_alias(name: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(name) else {
        return false;
    };
    let mut significant = name.chars().filter(|&c| !is_hfs_ignorable(c));
    let (Some(a), Some(b), Some(c), Some(d), None) = (
        significant.next(),
        significant.next(),
        significant.next(),
        significant.next(),
        significant.next(),
    ) else {
        return false;
    };
    if a != '.' {
        return false;
    }
    let candidate: String = [a, b, c, d].into_iter().collect();
    matches!(fold(&candidate).as_str(), ".GIT" | ".ORD")
}

/// Returns whether the stem of `segment` before its first `.` or `:` (with
/// trailing ASCII spaces trimmed) is a Windows reserved device name (`CON`,
/// `PRN`, `AUX`, `NUL`, or `COM`/`LPT` followed by `0..=9` or superscripts
/// `¹`, `²`, `³` — U+00B9, U+00B2, U+00B3), ignoring ASCII case.
pub fn is_windows_reserved_device(segment: &[u8]) -> bool {
    let stem_bytes = segment
        .split(|&b| b == b'.' || b == b':')
        .next()
        .unwrap_or_default();
    let Ok(stem) = std::str::from_utf8(stem_bytes) else {
        return false;
    };
    let stem = stem.trim_end_matches(' ');
    match stem.len() {
        3 => DEVICE_NAMES
            .iter()
            .any(|device| stem.eq_ignore_ascii_case(device)),
        4 | 5 => {
            let (Some(prefix), Some(rest)) = (stem.get(..3), stem.get(3..)) else {
                return false;
            };
            if !prefix.eq_ignore_ascii_case("COM") && !prefix.eq_ignore_ascii_case("LPT") {
                return false;
            }
            let mut chars = rest.chars();
            matches!(
                (chars.next(), chars.next()),
                (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
            )
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_matches_history_and_portable_vectors() {
        assert_eq!(fold("readme"), "README");
        assert_eq!(fold("ſ"), "S");
        assert_eq!(fold("ß"), "ß");
        assert_eq!(fold("aſıß"), "ASIß");
        assert_eq!(fold(".gıt"), ".GIT");
    }

    #[test]
    fn repository_alias_matches_history_vectors() {
        for alias in [
            ".ord",
            ".ORD",
            ".Ord",
            "ord~1",
            "ORD~1",
            "GIT~12",
            "git~0",
            ".git",
            ".git.",
            ".git ",
            ".ord. .",
            ".gıt",
            "gıt~3",
            "ord~1.",
            "G\u{131}T~9",
            ".git:$DATA",
            ".ord:$DATA",
            ".git :$DATA",
            ".ord.:stream",
            "GIT~1:$DATA",
            ".g\u{131}t:$DATA",
            "ORD~12 .:$DATA",
            ".git:",
        ] {
            assert!(is_repository_alias(alias.as_bytes()), "{alias:?}");
        }
        assert!(is_repository_alias(b".oRd \x20"));
        assert!(is_repository_alias(b"Git~7.."));
        assert!(is_repository_alias(b".git:\xff"));

        for allowed in [
            &b".ordx"[..],
            b"ord",
            b"ord~",
            b"ord~a",
            b"ord~1a",
            b"x.ord",
            b".or d",
            b".gitignore",
            b"git~",
            b".ord\xff",
            b"ord~\xd9\xa1", // Arabic-Indic digit one: not an ASCII digit
            b"2026-12-25T12:00.log",
            b"readme.txt:$DATA",
            b":.git",
        ] {
            assert!(!is_repository_alias(allowed), "{allowed:?}");
        }
    }

    #[test]
    fn hfs_repository_alias_strips_format_and_control_and_folds_unicode() {
        for alias in [
            ".git",
            ".ord",
            ".g\u{200c}it",
            ".o\u{feff}rd",
            "\u{200e}.GIT",
            ".g\u{206f}i\u{202a}t",
            ".g\u{200c}ıt",
            ".g\x01it",
            ".\x08ord",
            ".\x0egit",
            ".\x1ford",
            ".o\x7frd",
        ] {
            assert!(is_hfs_repository_alias(alias.as_bytes()), "{alias:?}");
        }
        for allowed in [
            &b".g\xe2\x80\x8citignore"[..],
            b".gitignore",
            b"ord",
            b".\x00git",
            b".\tgit",
            b".\ngit",
            b".\x0bgit",
            b".\x0cgit",
            b".\rgit",
            b"\xff.git",
        ] {
            assert!(!is_hfs_repository_alias(allowed), "{allowed:?}");
        }
    }

    #[test]
    fn windows_reserved_device_matches_portable_vectors() {
        for reserved in [
            "CON",
            "con",
            "PRN",
            "prn.log",
            "AUX",
            "aux",
            "NUL",
            "nul.txt",
            "COM0",
            "com0",
            "COM1",
            "Com9",
            "LPT0",
            "lpt0.txt",
            "lpt1.log",
            "LPT9",
            "COM\u{b9}",
            "com\u{b2}.txt",
            "COM\u{b3}",
            "LPT\u{b9}",
            "LPT\u{b2}",
            "lpt\u{b3}.log",
            "CON:$DATA",
            "NUL:stream",
            "CON .txt",
            "COM1 .txt",
            "CON   ",
            "COM0 .log",
            "LPT\u{b9} .txt",
            "COM\u{b2} :$DATA",
            "LPT\u{b3} :stream",
        ] {
            assert!(
                is_windows_reserved_device(reserved.as_bytes()),
                "{reserved:?}"
            );
        }
        assert!(is_windows_reserved_device(b"CON.\xff"));
        assert!(is_windows_reserved_device(b"CON:\xff"));

        for allowed in [
            "README",
            "console",
            "com10",
            "COM",
            "LPT",
            "nul_",
            "a.b",
            ".gitignore",
            "COM\u{b9}\u{b2}",
            "",
            ".",
            "2026-12-25T12:00.log",
            "readme.txt:$DATA",
            " CON",
            ":CON",
        ] {
            assert!(
                !is_windows_reserved_device(allowed.as_bytes()),
                "{allowed:?}"
            );
        }
        assert!(!is_windows_reserved_device(b"COM\xff"));
    }
}
