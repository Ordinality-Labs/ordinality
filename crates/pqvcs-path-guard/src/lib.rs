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

/// Folds one character to its Unicode simple uppercase: the character's
/// `to_uppercase` when that is exactly one character, otherwise the character
/// itself.
fn fold_char(c: char) -> char {
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// Folds each character to its Unicode simple uppercase: the character's
/// `to_uppercase` when that is exactly one character, otherwise the character
/// itself. `ı` becomes `I`, so `.gıt` folds to `.GIT`.
///
/// `shortcut: not NTFS's upcase table; upgrade if a real clash slips through.`
pub fn fold(s: &str) -> String {
    s.chars().map(fold_char).collect()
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
    let Some(&first) = trimmed.first() else {
        return false;
    };
    if trimmed.len() < 4 || (first.is_ascii() && !matches!(first, b'.' | b'O' | b'o' | b'G' | b'g'))
    {
        return false;
    }
    if trimmed.is_ascii() {
        if trimmed.len() == 4 {
            return trimmed.eq_ignore_ascii_case(b".ORD") || trimmed.eq_ignore_ascii_case(b".GIT");
        }
        return trimmed.get(..4).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case(b"ORD~") || prefix.eq_ignore_ascii_case(b"GIT~")
        }) && trimmed
            .get(4..)
            .is_some_and(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit));
    }
    let Ok(s) = std::str::from_utf8(trimmed) else {
        return false;
    };
    let mut folded = s.chars().map(fold_char);
    let (Some(a), Some(b), Some(c), Some(d)) =
        (folded.next(), folded.next(), folded.next(), folded.next())
    else {
        return false;
    };
    match [a, b, c, d] {
        ['.', 'O', 'R', 'D'] | ['.', 'G', 'I', 'T'] => folded.next().is_none(),
        ['O', 'R', 'D', '~'] | ['G', 'I', 'T', '~'] => {
            let mut has_digit = false;
            for ch in folded {
                if !ch.is_ascii_digit() {
                    return false;
                }
                has_digit = true;
            }
            has_digit
        }
        _ => false,
    }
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

/// Returns whether `name` is any repository alias of `.ord` or `.git`,
/// combining [`is_repository_alias`] (ASCII/Unicode simple-case variants,
/// trailing dots or spaces, NTFS stream suffixes, and Windows 8.3 short names)
/// and [`is_hfs_repository_alias`] (HFS+ ignorable-codepoint aliases).
pub fn is_any_repository_alias(name: &[u8]) -> bool {
    is_repository_alias(name) || is_hfs_repository_alias(name)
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
mod any_repository_alias_tests;

#[cfg(test)]
mod tests {
    use super::{fold, is_hfs_repository_alias, is_repository_alias, is_windows_reserved_device};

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
            ".g\u{131}t.",
            ".g\u{131}t ",
            "g\u{131}t~3..",
            "G\u{131}T~9 .",
            "ORD~12 .:$DATA",
            "ord~0123456789",
            "git~9876543210",
            ".git:",
        ] {
            assert!(is_repository_alias(alias.as_bytes()), "{alias:?}");
        }
        assert!(is_repository_alias(b".oRd \x20"));
        assert!(is_repository_alias(b"Git~7.."));
        assert!(is_repository_alias(b".git:\xff"));

        for allowed in [
            &b""[..],
            b".",
            b"...",
            b"   ",
            b".  .",
            b".ordx",
            b"ord",
            b"ord~",
            b"ord~a",
            b"ord~1a",
            b"x.ord",
            b".or d",
            b".gitignore",
            b"git~",
            b".ord\xff",
            b".git\xff",
            b"ord~1\xff",
            b"git~1\x80",
            b"\xff.git",
            b"\xfford~1",
            b"ord~\xd9\xa1",        // Arabic-Indic digit one: not an ASCII digit
            b"g\xc4\xb1t~",         // dotless i short name without digits
            b"g\xc4\xb1t~a",        // dotless i short name with non-digit
            b"g\xc4\xb1t~\xd9\xa1", // dotless i short name with Arabic-Indic digit
            b".g\xc4\xb1tx",        // dotless i with trailing character
            b"\xc4\xb1ord",         // non-ASCII first byte
            b".g\xc3\xaft",         // non-ASCII character that does not fold to 'I'
            b"2026-12-25T12:00.log",
            b"readme.txt:$DATA",
            b":.git",
        ] {
            assert!(!is_repository_alias(allowed), "{allowed:?}");
        }
    }

    fn reference_is_repository_alias(name: &[u8]) -> bool {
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

    #[test]
    fn repository_alias_matches_reference_fold_implementation() {
        let cores: &[&[u8]] = &[
            b"",
            b".",
            b"o",
            b"g",
            b".or",
            b".gi",
            b".ord",
            b".ORD",
            b".Ord",
            b".git",
            b".GIT",
            b".GiT",
            b".ordx",
            b".gitx",
            b"ord",
            b"git",
            b"ord~",
            b"git~",
            b"ORD~0",
            b"ord~1",
            b"GIT~9",
            b"git~12345",
            b"ord~1a",
            b"git~a1",
            b"README.md",
            b"Cargo.toml",
            b".gitignore",
            b".g\xc4\xb1t",
            b".G\xc4\xb1T",
            b".g\xc4\xb1tx",
            b"g\xc4\xb1t~",
            b"g\xc4\xb1t~0",
            b"g\xc4\xb1t~42",
            b"g\xc4\xb1t~4a",
            b"g\xc4\xb1t~\xd9\xa1",
            b"ord~\xd9\xa1",
            b"ord~\xef\xbc\x91",
            b"\xc4\xb1.git",
            b"\xc5\xbf.ord",
            b"\xc3\x9f.git",
            b".\xc3\x9frd",
            b".ord\xff",
            b".git\x80",
            b"ord~1\xff",
            b"git~2\xfe",
            b"\xff.ord",
            b"\x80git~1",
        ];
        let suffixes: &[&[u8]] = &[
            b"",
            b".",
            b" ",
            b"..",
            b"  ",
            b". . ",
            b":$DATA",
            b" .:$DATA",
            b":stream",
            b":\xff",
            b"\xff",
            b" \xff",
        ];
        let mut buf = Vec::new();
        for core in cores {
            for suffix in suffixes {
                buf.clear();
                buf.extend_from_slice(core);
                buf.extend_from_slice(suffix);
                assert_eq!(
                    is_repository_alias(&buf),
                    reference_is_repository_alias(&buf),
                    "mismatch for {buf:?}"
                );
            }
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
