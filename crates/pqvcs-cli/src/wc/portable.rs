//! Windows and portability rules (Requirement 10).
//!
//! Names in a Tree are bytes. Some names can't be written faithfully to a
//! Windows disk, or to any case-insensitive disk. These functions say which,
//! and why, without touching the disk. The 8.3 short-name alias check needs
//! the disk, so it lives in checkout, not here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt as _;

/// Why a path can't be (or may not be) written faithfully on another disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Problem {
    /// Equal to an earlier name after per-character simple uppercase.
    CaseClash,
    /// A Windows device name such as `NUL` or `COM1`, with or without an extension.
    ReservedName,
    /// Contains `<`, `>`, `:`, `"`, `/`, `\`, `|`, `?`, `*` or a byte below 32.
    BadCharacter,
    /// Ends in a space or a period.
    TrailingDotOrSpace,
    /// Not valid UTF-8, so it has no Windows (UTF-16) spelling.
    NotUtf8,
    /// Longer than 255 UTF-16 code units.
    ComponentTooLong,
    /// A name that is another file's 8.3 short name (found by checkout only).
    ShortNameAlias,
    /// A path longer than 260 characters.
    PathTooLong,
}

impl Problem {
    /// The reason as shown to the user and recorded in the WC_State.
    pub fn reason(self) -> &'static str {
        match self {
            Self::CaseClash => "case clash",
            Self::ReservedName => "reserved name",
            Self::BadCharacter => "bad character",
            Self::TrailingDotOrSpace => "trailing dot or space",
            Self::NotUtf8 => "not UTF-8",
            Self::ComponentTooLong => "name too long",
            Self::ShortNameAlias => "short-name alias",
            Self::PathTooLong => "path too long",
        }
    }
}

/// The longest path Win32 accepts without long-path opt-in, in UTF-16 code
/// units (Requirement 10.9).
pub const MAX_PATH_CHARS: usize = 260;

/// The longest name NTFS accepts, in UTF-16 code units (Requirement 10.2).
const MAX_NAME_UNITS: usize = 255;

/// Windows device names without a digit. `COM` and `LPT` take one more
/// character: `0` to `9`, or the superscripts `¹`, `²`, `³` (U+00B9, U+00B2,
/// U+00B3).
const DEVICE_NAMES: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

pub(crate) fn is_hfs_repository_alias(name: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(name) else {
        return false;
    };
    let significant = name.chars().filter(|c| {
        !matches!(
            c,
            '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}'
        )
    });
    let matches = |alias: &str| {
        significant
            .clone()
            .map(|c| c.to_ascii_lowercase())
            .eq(alias.chars())
    };
    matches(".git") || matches(".sor")
}

/// Why Windows can't hold `name` as a file name, or `None` when it can.
///
/// When several reasons apply, the first of this list is returned: not UTF-8,
/// bad character, reserved name, trailing dot or space, name too long.
/// `ShortNameAlias` is never returned (it needs the disk).
pub fn windows_name_problem(name: &[u8]) -> Option<Problem> {
    let Ok(text) = std::str::from_utf8(name) else {
        return Some(Problem::NotUtf8);
    };
    if text.bytes().any(|b| {
        b < 32
            || matches!(
                b,
                b'<' | b'>' | b':' | b'"' | b'/' | b'\\' | b'|' | b'?' | b'*'
            )
    }) {
        return Some(Problem::BadCharacter);
    }
    if is_reserved(text) {
        return Some(Problem::ReservedName);
    }
    if text.ends_with(' ') || text.ends_with('.') {
        return Some(Problem::TrailingDotOrSpace);
    }
    if text.encode_utf16().count() > MAX_NAME_UNITS {
        return Some(Problem::ComponentTooLong);
    }
    None
}

/// Whether the part of `text` before its first `.` is a device name, ignoring
/// ASCII case.
fn is_reserved(text: &str) -> bool {
    let stem = text.split('.').next().unwrap_or_default();
    let upper = stem.to_ascii_uppercase();
    if DEVICE_NAMES.contains(&upper.as_str()) {
        return true;
    }
    // COM or LPT, then one digit 0 to 9 or one of the superscripts 1 to 3.
    let Some(digit) = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
    else {
        return false;
    };
    let mut chars = digit.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
    )
}

/// Folds each character to its Unicode simple uppercase: the character's
/// `to_uppercase` when that is exactly one character, otherwise the character
/// itself (Requirements 2.9, 10.1).
///
/// `shortcut: not NTFS's upcase table; upgrade if a real clash slips through.`
pub fn fold(name: &str) -> String {
    name.chars()
        .map(|c| {
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

/// The comparison key of a name on a case-insensitive disk: [`fold`] for
/// UTF-8, ASCII uppercase otherwise.
pub(crate) fn fold_key(name: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(name) {
        Ok(s) => fold(s).into_bytes(),
        Err(_) => name.to_ascii_uppercase(),
    }
}

/// HFS+'s decomposed spelling: the Unicode 3.2/kernel decomposition tables
/// of `fs-mac-unicode`, including TN1150's excluded ranges, canonical ordering
/// and pass-through of supplementary UTF-16 surrogate pairs. The input is a
/// valid `str`, so conversion back to UTF-8 cannot fail; the fallback only
/// keeps this total if the table contract ever changes.
fn hfs_nfd(s: &str) -> String {
    let units = fs_mac_unicode::hfs_unicode::decompose_str(s);
    String::from_utf16(&units).unwrap_or_else(|_| s.to_owned())
}

/// How a volume treats canonically equivalent Unicode names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Normalization {
    /// Canonically equivalent byte strings name distinct entries.
    #[default]
    None,
    /// Full canonical decomposition, as APFS compares names.
    Canonical,
    /// HFS+'s decomposition: canonical decomposition except the ranges TN1150
    /// excludes (U+2000..=U+2FFF, U+F900..=U+FAFF and U+2F800..=U+2FAFF).
    Hfs,
}

impl Normalization {
    /// Whether canonically equivalent byte strings can name one entry.
    pub fn insensitive(self) -> bool {
        self != Self::None
    }

    /// The `.sor/config` spelling of this rule.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Canonical => "canonical",
            Self::Hfs => "hfs",
        }
    }

    /// The decomposed spelling this normalization compares.
    fn decompose(self, s: &str) -> String {
        match self {
            Self::None => s.to_owned(),
            Self::Canonical => s.nfd().collect(),
            Self::Hfs => hfs_nfd(s),
        }
    }
}

/// How a volume compares names, from the case and normalization probes
/// (Requirements 6.4, 10.1). NTFS ignores case only; APFS and HFS+ ignore
/// both case and their own Unicode normalization rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NameFolding {
    /// Names equal after [`fold`] name one entry.
    pub case: bool,
    /// The canonical-equivalence rule the volume applies.
    pub normalization: Normalization,
}

impl NameFolding {
    /// Whether two different byte strings can name one entry.
    pub fn any(self) -> bool {
        self.case || self.normalization.insensitive()
    }

    /// The comparison key of `name`: names with equal keys name one entry on
    /// the volume. Case folding works on the original spelling unless the
    /// volume also normalizes; then the name is decomposed before and after
    /// folding, so `j\u{30c}`, `J\u{30c}` and `\u{1f0}` share a key.
    /// Names that aren't UTF-8 fold ASCII only.
    pub fn key(self, name: &[u8]) -> Vec<u8> {
        let Ok(s) = std::str::from_utf8(name) else {
            return if self.case {
                name.to_ascii_uppercase()
            } else {
                name.to_vec()
            };
        };
        if !self.normalization.insensitive() {
            return if self.case {
                fold(s).into_bytes()
            } else {
                name.to_vec()
            };
        }
        let decomposed = self.normalization.decompose(s);
        if !self.case {
            return decomposed.into_bytes();
        }
        let folded = fold(&decomposed);
        self.normalization.decompose(&folded).into_bytes()
    }
}

/// The indices, in ascending order, of the names that lose a case clash:
/// each group of names equal after [`fold`] keeps its first name in byte
/// order (for equal bytes, its lowest index), and the others are returned.
pub fn case_clashes(names: &[&[u8]]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..names.len()).collect();
    order.sort_by_key(|&i| (names.get(i).copied().unwrap_or_default(), i));
    let mut seen = BTreeSet::new();
    let mut losers = Vec::new();
    for i in order {
        let key = fold_key(names.get(i).copied().unwrap_or_default());
        if !seen.insert(key) {
            losers.push(i);
        }
    }
    losers.sort_unstable();
    losers
}

/// The components of `path` as `(parent prefix, name, prefix including name)`.
fn components(path: &[u8]) -> Vec<(&[u8], &[u8], &[u8])> {
    let mut out = Vec::new();
    let mut start = 0usize;
    loop {
        let rest = path.get(start..).unwrap_or_default();
        let found = rest.iter().position(|&b| b == b'/');
        let end = start.saturating_add(found.unwrap_or(rest.len()));
        out.push((
            path.get(..start.saturating_sub(1)).unwrap_or_default(),
            path.get(start..end).unwrap_or_default(),
            path.get(..end).unwrap_or_default(),
        ));
        if found.is_none() {
            return out;
        }
        start = end.saturating_add(1);
    }
}

/// The tree path as an operating-system path. Unix names are bytes, so this
/// conversion is exact there. Windows names are Unicode; a byte string that is
/// not UTF-8 has no spelling there, but such a path already has
/// [`Problem::NotUtf8`] ahead of any length warning.
#[cfg(unix)]
fn tree_os_path(path: &[u8]) -> Option<PathBuf> {
    Some(PathBuf::from(OsStr::from_bytes(path)))
}

/// The tree path as an operating-system path; see the Unix copy above.
#[cfg(windows)]
fn tree_os_path(path: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(path).ok().map(PathBuf::from)
}

/// The tree path as an operating-system path on a platform other than Unix or
/// Windows; see the Unix copy above.
#[cfg(not(any(unix, windows)))]
fn tree_os_path(path: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(path).ok().map(PathBuf::from)
}

/// UTF-16 units in valid UTF-8 runs of `bytes`. Bytes outside those runs have
/// no UTF-16 spelling; count each as one unit rather than collapsing them into
/// replacement characters. Such a tree path is already [`Problem::NotUtf8`],
/// so this matters only for a non-UTF-8 repository root on a Unix disk.
#[cfg(not(windows))]
fn exact_utf16_units(bytes: &[u8]) -> usize {
    let mut units = 0usize;
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                units = units.saturating_add(valid.encode_utf16().count());
                rest = &[];
            }
            Err(error) => {
                let valid_len = error.valid_up_to();
                if let Some(valid) = rest.get(..valid_len) {
                    if let Ok(valid) = std::str::from_utf8(valid) {
                        units = units.saturating_add(valid.encode_utf16().count());
                    }
                }
                let invalid_len = error
                    .error_len()
                    .unwrap_or_else(|| rest.len().saturating_sub(valid_len));
                units = units.saturating_add(invalid_len);
                rest = rest
                    .get(valid_len.saturating_add(invalid_len)..)
                    .unwrap_or_default();
            }
        }
    }
    units
}

/// The exact length of an OS path in UTF-16 code units on Windows.
#[cfg(windows)]
fn os_path_units(path: &Path) -> usize {
    path.as_os_str().encode_wide().count()
}

/// The exact length of an OS path in UTF-16 code units wherever its bytes are
/// valid UTF-8, without lossy replacement where they are not.
#[cfg(not(windows))]
fn os_path_units(path: &Path) -> usize {
    exact_utf16_units(path.as_os_str().as_encoded_bytes())
}

/// Whether `root` joined to the repository-relative `path` is over the Win32
/// path-length warning limit.
fn path_too_long(root: &Path, path: &[u8]) -> bool {
    tree_os_path(path)
        .map(|relative| root.join(relative))
        .is_some_and(|joined| os_path_units(&joined) > MAX_PATH_CHARS)
}

/// The Portability_Warnings for paths about to be recorded (Requirements
/// 10.1, 10.2, 10.9): one `(path, problem)` per flagged path, in input order.
/// `tree_paths` are repository-relative; `root` is the repository root.
///
/// A path is flagged for the first of: a component with a
/// [`windows_name_problem`] (the first such component from the root), a
/// component that loses a case clash against a sibling of the same parent (a
/// losing directory flags every path below it), or a length over
/// [`MAX_PATH_CHARS`] UTF-16 code units once joined to `root`, measured as the
/// operating system will see the path.
pub fn portability_warnings(root: &Path, tree_paths: &[Vec<u8>]) -> Vec<(Vec<u8>, Problem)> {
    let mut siblings: BTreeMap<&[u8], BTreeSet<&[u8]>> = BTreeMap::new();
    for path in tree_paths {
        for (parent, name, _) in components(path) {
            siblings.entry(parent).or_default().insert(name);
        }
    }
    let mut losing_prefixes: BTreeSet<Vec<u8>> = BTreeSet::new();
    for (parent, names) in &siblings {
        let names: Vec<&[u8]> = names.iter().copied().collect();
        for i in case_clashes(&names) {
            let mut prefix = parent.to_vec();
            if !prefix.is_empty() {
                prefix.push(b'/');
            }
            prefix.extend_from_slice(names.get(i).copied().unwrap_or_default());
            losing_prefixes.insert(prefix);
        }
    }

    let mut out = Vec::new();
    for path in tree_paths {
        let parts = components(path);
        let problem = parts
            .iter()
            .find_map(|(_, name, _)| windows_name_problem(name))
            .or_else(|| {
                parts
                    .iter()
                    .any(|(_, _, prefix)| losing_prefixes.contains(*prefix))
                    .then_some(Problem::CaseClash)
            })
            .or_else(|| path_too_long(root, path).then_some(Problem::PathTooLong));
        if let Some(problem) = problem {
            out.push((path.clone(), problem));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(windows))]
    #[test]
    fn non_utf8_length_bytes_are_not_collapsed() {
        assert_eq!(exact_utf16_units(b"a\xffb"), 3);
        assert_eq!(exact_utf16_units(b"\xe2\x82"), 2);
        assert_eq!(exact_utf16_units("\u{1F600}".as_bytes()), 2);
    }
}
