//! Windows and portability rules (Requirement 10).
//!
//! Names in a Tree are bytes. Some names can't be written faithfully to a
//! Windows disk, or to any case-insensitive disk. These functions say which,
//! and why, without touching the disk. The 8.3 short-name alias check needs
//! the disk, so it lives in checkout, not here.

use std::collections::{BTreeSet, HashMap, HashSet};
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
    if name.is_ascii() {
        return name.to_ascii_uppercase();
    }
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
    if names.len() < 2 {
        return Vec::new();
    }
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

/// Zero-allocation iterator over the components of a `/`-separated path as
/// `(parent prefix, name, prefix including name)`.
struct Components<'a> {
    path: &'a [u8],
    start: usize,
    done: bool,
}

impl<'a> Iterator for Components<'a> {
    type Item = (&'a [u8], &'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let rest = self.path.get(self.start..).unwrap_or_default();
        let found = rest.iter().position(|&b| b == b'/');
        let end = self.start.saturating_add(found.unwrap_or(rest.len()));
        let item = (
            self.path
                .get(..self.start.saturating_sub(1))
                .unwrap_or_default(),
            self.path.get(self.start..end).unwrap_or_default(),
            self.path.get(..end).unwrap_or_default(),
        );
        if found.is_none() {
            self.done = true;
        } else {
            self.start = end.saturating_add(1);
        }
        Some(item)
    }
}

/// The components of `path` as `(parent prefix, name, prefix including name)`.
fn components(path: &[u8]) -> Components<'_> {
    Components {
        path,
        start: 0,
        done: false,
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

/// Fast path for [`path_too_long`] using the precomputed UTF-16 unit length of
/// `root` plus any join separator (`os_path_units(&root.join("x")) - 1`).
fn path_too_long_with_base(root: &Path, base_units: usize, path: &[u8]) -> bool {
    if path.is_empty()
        || path.starts_with(b"/")
        || (cfg!(windows) && (path.starts_with(b"\\") || path.get(1) == Some(&b':')))
    {
        return path_too_long(root, path);
    }
    // UTF-16 code unit length never exceeds byte length (valid UTF-8 encodes
    // 1..=4 bytes into 1..=2 UTF-16 units, and invalid Unix bytes count as 1).
    if base_units.saturating_add(path.len()) <= MAX_PATH_CHARS {
        return false;
    }
    #[cfg(unix)]
    let path_units = exact_utf16_units(path);
    #[cfg(not(unix))]
    let path_units = match std::str::from_utf8(path) {
        Ok(text) => text.encode_utf16().count(),
        Err(_) => return false,
    };
    base_units.saturating_add(path_units) > MAX_PATH_CHARS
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
pub fn portability_warnings<'a>(root: &Path, tree_paths: &[&'a [u8]]) -> Vec<(&'a [u8], Problem)> {
    if tree_paths.is_empty() {
        return Vec::new();
    }
    let mut siblings: HashMap<&'a [u8], BTreeSet<&'a [u8]>> = HashMap::new();
    let mut checked_names: HashSet<&'a [u8]> = HashSet::new();
    let mut bad_names: HashMap<&'a [u8], Problem> = HashMap::new();
    for &path in tree_paths {
        for (parent, name, _) in components(path) {
            if siblings.entry(parent).or_default().insert(name) && checked_names.insert(name) {
                if let Some(problem) = windows_name_problem(name) {
                    bad_names.insert(name, problem);
                }
            }
        }
    }

    let mut losing_prefixes: HashSet<Vec<u8>> = HashSet::new();
    let mut seen_folded: HashSet<Vec<u8>> = HashSet::new();
    for (parent, names) in &siblings {
        if names.len() < 2 {
            continue;
        }
        seen_folded.clear();
        for &name in names {
            if !seen_folded.insert(fold_key(name)) {
                let mut prefix = Vec::with_capacity(
                    parent
                        .len()
                        .saturating_add(usize::from(!parent.is_empty()))
                        .saturating_add(name.len()),
                );
                prefix.extend_from_slice(parent);
                if !parent.is_empty() {
                    prefix.push(b'/');
                }
                prefix.extend_from_slice(name);
                losing_prefixes.insert(prefix);
            }
        }
    }

    let base_units = os_path_units(&root.join("x")).saturating_sub(1);
    let check_bad = !bad_names.is_empty();
    let check_clashes = !losing_prefixes.is_empty();
    let mut out = Vec::new();
    for &path in tree_paths {
        let problem = (check_bad)
            .then(|| components(path).find_map(|(_, name, _)| bad_names.get(name).copied()))
            .flatten()
            .or_else(|| {
                (check_clashes
                    && components(path).any(|(_, _, prefix)| losing_prefixes.contains(prefix)))
                .then_some(Problem::CaseClash)
            })
            .or_else(|| {
                path_too_long_with_base(root, base_units, path).then_some(Problem::PathTooLong)
            });
        if let Some(problem) = problem {
            out.push((path, problem));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem(name: &str) -> Option<Problem> {
        windows_name_problem(name.as_bytes())
    }

    #[test]
    fn name_examples() {
        assert_eq!(problem("nul.txt"), Some(Problem::ReservedName));
        assert_eq!(problem("COM¹"), Some(Problem::ReservedName));
        assert_eq!(problem("LPT0"), Some(Problem::ReservedName));
        assert_eq!(problem("aux"), Some(Problem::ReservedName));
        assert_eq!(problem("a."), Some(Problem::TrailingDotOrSpace));
        assert_eq!(problem("a "), Some(Problem::TrailingDotOrSpace));
        assert_eq!(problem("a:b"), Some(Problem::BadCharacter));
        assert_eq!(problem("a\tb"), Some(Problem::BadCharacter));
        assert_eq!(windows_name_problem(b"a\xffb"), Some(Problem::NotUtf8));
        assert_eq!(problem(&"a".repeat(255)), None);
        assert_eq!(problem(&"a".repeat(256)), Some(Problem::ComponentTooLong));
        // 128 characters of two UTF-16 units each.
        assert_eq!(problem(&"\u{1F600}".repeat(127)), None);
        assert_eq!(
            problem(&"\u{1F600}".repeat(128)),
            Some(Problem::ComponentTooLong)
        );
        for fine in [
            "README",
            "console",
            "com10",
            "COM",
            "nul_",
            "a.b",
            ".gitignore",
            "COM¹²",
        ] {
            assert_eq!(problem(fine), None, "{fine}");
        }
    }

    #[test]
    fn fold_examples() {
        assert_eq!(fold("readme"), "README");
        assert_eq!(fold("ſ"), "S");
        // `ß` uppercases to two characters, so it stays.
        assert_eq!(fold("ß"), "ß");
    }

    #[test]
    fn name_folding_follows_the_volume() {
        let nfc = "caf\u{e9}".as_bytes();
        let nfd = "cafe\u{301}".as_bytes();
        let nfd_upper = "CAFE\u{301}".as_bytes();
        let j_lower = "j\u{30c}".as_bytes();
        let j_upper = "J\u{30c}".as_bytes();
        let j_composed = "\u{1f0}".as_bytes();

        let none = NameFolding::default();
        assert!(!none.any());
        assert_ne!(none.key(b"README"), none.key(b"readme"));
        assert_ne!(none.key(nfc), none.key(nfd));

        // NTFS: case only, on the original spelling.
        let ntfs = NameFolding {
            case: true,
            normalization: Normalization::None,
        };
        assert_eq!(ntfs.key(b"README"), ntfs.key(b"readme"));
        assert_ne!(ntfs.key(nfc), ntfs.key(nfd));
        assert_eq!(ntfs.key(j_lower), ntfs.key(j_upper));
        assert_ne!(ntfs.key(j_composed), ntfs.key(j_upper));
        assert_eq!(ntfs.key(&[0xff, b'a']), ntfs.key(&[0xff, b'A']));

        // Normalization only (case-sensitive APFS).
        let norm = NameFolding {
            case: false,
            normalization: Normalization::Canonical,
        };
        assert_eq!(norm.key(nfc), norm.key(nfd));
        assert_ne!(norm.key(b"README"), norm.key(b"readme"));
        assert_ne!(norm.key(j_lower), norm.key(j_upper));
        assert_eq!(norm.key(j_composed), norm.key(j_lower));

        // APFS and HFS+: both.
        let apfs = NameFolding {
            case: true,
            normalization: Normalization::Canonical,
        };
        assert_eq!(apfs.key(nfc), apfs.key(nfd));
        assert_eq!(apfs.key(nfc), apfs.key(nfd_upper));
        assert_eq!(apfs.key(j_lower), apfs.key(j_upper));
        assert_eq!(apfs.key(j_composed), apfs.key(j_upper));
        assert_ne!(apfs.key(b"cafe"), apfs.key(nfc));
    }

    #[test]
    fn hfs_folding_keeps_tn1150_exclusions_apart() {
        let hfs = NameFolding {
            case: false,
            normalization: Normalization::Hfs,
        };
        let canonical = NameFolding {
            case: false,
            normalization: Normalization::Canonical,
        };
        let compatibility = "\u{f900}".as_bytes();
        let unified = "\u{8c48}".as_bytes();
        assert_ne!(hfs.key(compatibility), hfs.key(unified));
        assert_eq!(canonical.key(compatibility), canonical.key(unified));

        // TN1150 also excludes the whole U+2000..=U+2FFF block: U+2126
        // (OHM SIGN) and U+03A9 (GREEK CAPITAL LETTER OMEGA) stay apart on HFS+.
        assert_ne!(
            hfs.key("\u{2126}".as_bytes()),
            hfs.key("\u{3a9}".as_bytes())
        );
        assert_eq!(
            canonical.key("\u{2126}".as_bytes()),
            canonical.key("\u{3a9}".as_bytes())
        );

        // Unicode 3.2 did not yet encode these Balinese decompositions, so
        // the HFS+ kernel leaves them composed even though current NFD doesn't.
        let balinese = "\u{1b06}".as_bytes();
        let balinese_decomposed = "\u{1b05}\u{1b35}".as_bytes();
        assert_ne!(hfs.key(balinese), hfs.key(balinese_decomposed));
        assert_eq!(canonical.key(balinese), canonical.key(balinese_decomposed));
    }

    #[test]
    fn hfs_decomposition_orders_combining_marks() {
        let hfs = NameFolding {
            case: false,
            normalization: Normalization::Hfs,
        };
        let canonical = NameFolding {
            case: false,
            normalization: Normalization::Canonical,
        };
        // U+0315 has class 232 and U+0300 class 230. HFS+ ordering outside the
        // excluded ranges is the same canonical ordering as NFD.
        let reordered = "a\u{315}\u{300}".as_bytes();
        let ordered = "a\u{300}\u{315}".as_bytes();
        assert_eq!(hfs.key(reordered), hfs.key(ordered));
        assert_eq!(hfs.key(reordered), canonical.key(ordered));
        // Hangul syllables are outside TN1150's exclusions and decompose.
        assert_eq!(
            hfs.key("\u{ac01}".as_bytes()),
            hfs.key("\u{1100}\u{1161}\u{11a8}".as_bytes())
        );
    }

    #[test]
    fn clash_examples() {
        let names: [&[u8]; 4] = [b"README", b"b", b"readme", b"Readme"];
        assert_eq!(case_clashes(&names), vec![2, 3]);
        // The first in byte order wins, whatever the input order.
        let names: [&[u8]; 2] = [b"readme", b"README"];
        assert_eq!(case_clashes(&names), vec![0]);
    }

    #[test]
    fn warning_examples() {
        let root = Path::new("/r");
        let long = format!("{}/{}", "d".repeat(130), "f".repeat(130));
        let paths: Vec<&[u8]> = vec![
            b"README",
            b"readme",
            b"src/nul.txt",
            b"Docs/a",
            b"docs/b",
            b"ok/file",
            long.as_bytes(),
        ];
        let got = portability_warnings(root, &paths);
        let want: Vec<(&[u8], Problem)> = vec![
            (b"readme", Problem::CaseClash),
            (b"src/nul.txt", Problem::ReservedName),
            (b"docs/b", Problem::CaseClash),
            (long.as_bytes(), Problem::PathTooLong),
        ];
        assert_eq!(got, want);
        // `/r` is two units and the join separator is one, so a 257-unit
        // tree path fills the joined path exactly to the 260-unit limit.
        let at_limit = "a".repeat(100) + "/" + &"b".repeat(156);
        assert_eq!(at_limit.len(), 257);
        assert!(portability_warnings(root, &[at_limit.as_bytes()]).is_empty());
    }

    #[test]
    fn path_length_includes_the_repository_root() {
        // The root is 201 units. Joining adds one separator unit, so tree
        // paths of 58 and 59 units land exactly at and just over the limit.
        let root = PathBuf::from(format!("/{}", "r".repeat(200)));
        let at = "a".repeat(58);
        assert!(portability_warnings(&root, &[at.as_bytes()]).is_empty());
        let over = "a".repeat(59);
        let got = portability_warnings(&root, &[over.as_bytes()]);
        assert_eq!(got, vec![(over.as_bytes(), Problem::PathTooLong)]);
    }

    #[test]
    fn path_length_counts_utf16_units_exactly() {
        // `/r` plus the join separator is three units. These tree paths are
        // 257 units, and every component also fits the tree format's 255-byte
        // name limit. In bytes the `é` form is far longer; in Unicode scalar
        // values the astral form is far shorter. Neither mistake may change
        // the verdict.
        let root = Path::new("/r");
        let bmp = format!("{}/{}/x", "é".repeat(127), "é".repeat(127));
        assert!(portability_warnings(root, &[bmp.as_bytes()]).is_empty());
        let astral = format!("{}/{}/xxx", "\u{1F600}".repeat(63), "\u{1F600}".repeat(63));
        assert!(portability_warnings(root, &[astral.as_bytes()]).is_empty());
        let over = format!("{}/{}/xxxx", "\u{1F600}".repeat(63), "\u{1F600}".repeat(63));
        assert_eq!(
            portability_warnings(root, &[over.as_bytes()]),
            vec![(over.as_bytes(), Problem::PathTooLong)]
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_root_bytes_are_not_collapsed() {
        use std::os::unix::ffi::OsStrExt as _;

        // `/`, 198 ASCII bytes and two bytes of an incomplete UTF-8 sequence
        // are 201 units by the lossless rule above. The join separator and a
        // 58-unit tree path fill the joined path exactly to the limit.
        let mut root_bytes = b"/".to_vec();
        root_bytes.extend_from_slice("r".repeat(198).as_bytes());
        root_bytes.extend_from_slice(b"\xe2\x82");
        let root = Path::new(OsStr::from_bytes(&root_bytes));
        let at = "a".repeat(58);
        assert!(portability_warnings(root, &[at.as_bytes()]).is_empty());
        let over = "a".repeat(59);
        let got = portability_warnings(root, &[over.as_bytes()]);
        assert_eq!(got, vec![(over.as_bytes(), Problem::PathTooLong)]);
    }

    #[cfg(not(windows))]
    #[test]
    fn non_utf8_length_bytes_are_not_collapsed() {
        assert_eq!(exact_utf16_units(b"a\xffb"), 3);
        assert_eq!(exact_utf16_units(b"\xe2\x82"), 2);
        assert_eq!(exact_utf16_units("\u{1F600}".as_bytes()), 2);
    }

    #[test]
    fn reserved_name_ascii_case_variants() {
        for reserved in [
            "con",
            "Con",
            "CON",
            "prn",
            "PrN.log",
            "aux",
            "AuX.tar.gz",
            "nul",
            "NuL.txt",
            "com0",
            "CoM9.bin",
            "com\u{b9}",
            "cOm\u{b2}.txt",
            "COM\u{b3}",
            "lpt0",
            "LpT5",
            "lpt\u{b9}",
            "Lpt\u{b2}.doc",
            "LPT\u{b3}",
        ] {
            assert_eq!(problem(reserved), Some(Problem::ReservedName), "{reserved}");
        }
        for fine in [
            "com",
            "lpt",
            "com10",
            "lpt10",
            "coma",
            "lpt_",
            "com\u{b9}1",
            "éé",
            "éa",
            "nul_",
            "acon",
            "",
        ] {
            assert_eq!(problem(fine), None, "{fine}");
        }
    }

    #[test]
    fn path_length_handles_trailing_separators_empty_root_and_edge_paths() {
        // Root `/` already ends in a separator, so joining adds no extra unit:
        // 1 + 259 = 260 (ok), 1 + 260 = 261 (too long).
        let slash = Path::new("/");
        let at_259 = format!("{}/{}", "a".repeat(129), "b".repeat(129));
        let at_260 = format!("{}/{}", "a".repeat(130), "b".repeat(129));
        assert!(portability_warnings(slash, &[at_259.as_bytes()]).is_empty());
        assert_eq!(
            portability_warnings(slash, &[at_260.as_bytes()]),
            vec![(at_260.as_bytes(), Problem::PathTooLong)]
        );

        // Trailing separator on `/r/` should match `/r` (3 base units).
        let trailing = Path::new("/r/");
        let at_257 = format!("{}/{}", "a".repeat(100), "b".repeat(156));
        let at_258 = format!("{}/{}", "a".repeat(100), "b".repeat(157));
        assert!(portability_warnings(trailing, &[at_257.as_bytes()]).is_empty());
        assert_eq!(
            portability_warnings(trailing, &[at_258.as_bytes()]),
            vec![(at_258.as_bytes(), Problem::PathTooLong)]
        );

        // Empty root has 0 base units: 260 ok, 261 too long.
        let empty_root = Path::new("");
        let at_261 = format!("{}/{}", "a".repeat(130), "b".repeat(130));
        assert!(portability_warnings(empty_root, &[at_260.as_bytes()]).is_empty());
        assert_eq!(
            portability_warnings(empty_root, &[at_261.as_bytes()]),
            vec![(at_261.as_bytes(), Problem::PathTooLong)]
        );

        // Empty path and leading-slash path fall back to `path_too_long`.
        let long_root = PathBuf::from(format!("/{}", "r".repeat(260)));
        assert_eq!(
            portability_warnings(&long_root, &[b""]),
            vec![(b"".as_slice(), Problem::PathTooLong)]
        );
        assert!(portability_warnings(&long_root, &[b"/short"]).is_empty());
    }

    #[test]
    fn precedence_across_shared_directories() {
        let root = PathBuf::from(format!("/{}", "r".repeat(240)));
        let long_clashing_child = format!("docs/{}", "f".repeat(30));
        let paths: Vec<&[u8]> = vec![
            b"Docs/ok",
            // Parent `docs` loses a case clash, but child `nul` has a
            // `windows_name_problem` which takes precedence over `CaseClash`.
            b"docs/nul",
            // Parent `docs` loses a case clash and total path exceeds 260;
            // `CaseClash` takes precedence over `PathTooLong`.
            long_clashing_child.as_bytes(),
            // Shared bad ancestor `con` (ReservedName) takes precedence over
            // child `a.` (TrailingDotOrSpace) because components are checked
            // from root to leaf.
            b"con/a.",
            b"con/ok",
        ];
        let got = portability_warnings(&root, &paths);
        assert_eq!(
            got,
            vec![
                (b"docs/nul".as_slice(), Problem::ReservedName),
                (long_clashing_child.as_bytes(), Problem::CaseClash),
                (b"con/a.".as_slice(), Problem::ReservedName),
                (b"con/ok".as_slice(), Problem::ReservedName),
            ]
        );
    }
}
