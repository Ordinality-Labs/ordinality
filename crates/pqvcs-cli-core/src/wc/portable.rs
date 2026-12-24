//! Windows and portability rules (Requirement 10).
//!
//! Names in a Tree are bytes. Some names can't be written faithfully to a
//! Windows disk, or to any case-insensitive disk. These functions say which,
//! and why, without touching the disk. The 8.3 short-name alias check needs
//! the disk, so it lives in checkout, not here.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;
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
const MAX_PATH_CHARS: usize = 260;

/// The longest name NTFS accepts, in UTF-16 code units (Requirement 10.2).
const MAX_NAME_UNITS: usize = 255;

/// Windows device names without a digit. `COM` and `LPT` take one more
/// character: `0` to `9`, or the superscripts `¹`, `²`, `³` (U+00B9, U+00B2,
/// U+00B3).
const DEVICE_NAMES: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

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

/// Returns whether `name` folds to `.ord` or `.git` under HFS+ ignorable-codepoint
/// and case-folding rules.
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
pub fn fold_key(name: &[u8]) -> Vec<u8> {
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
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

    /// The `.ord/config` spelling of this rule.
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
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
/// `MAX_PATH_CHARS` (260) UTF-16 code units once joined to `root`, measured as the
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

/// The byte immediately following `b'/'` (`0x2F` -> `0x30`, i.e. `b'0'`), used
/// as the exclusive upper bound for keys sharing a `parent/` prefix in a sorted
/// `BTreeMap<Vec<u8>, _>`.
const SLASH_NEXT: u8 = b'0';
const _: () = assert!(b'/' + 1 == SLASH_NEXT);

/// Collects the sorted, deduplicated direct child component names under
/// `parent` from `new` using bounded `BTreeMap::range` lookups that skip over
/// deeper subtrees in `O(log N)` per child directory.
fn collect_direct_children<'a, V>(
    new: &'a BTreeMap<Vec<u8>, V>,
    parent: &[u8],
    out: &mut Vec<&'a [u8]>,
) {
    out.clear();
    let (mut start_bound, end_bound, prefix_len) = if parent.is_empty() {
        (Bound::Unbounded, Bound::Unbounded, 0usize)
    } else {
        let len = parent.len().saturating_add(1);
        let mut lower = Vec::with_capacity(len);
        lower.extend_from_slice(parent);
        lower.push(b'/');
        let mut upper = Vec::with_capacity(len);
        upper.extend_from_slice(parent);
        upper.push(SLASH_NEXT);
        (Bound::Included(lower), Bound::Excluded(upper), len)
    };

    loop {
        let mut next_start: Option<Vec<u8>> = None;
        let range_start = match &start_bound {
            Bound::Included(v) => Bound::Included(v.as_slice()),
            Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
            Bound::Unbounded => Bound::Unbounded,
        };
        let range_end = match &end_bound {
            Bound::Included(v) => Bound::Included(v.as_slice()),
            Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
            Bound::Unbounded => Bound::Unbounded,
        };
        for (key, _) in new.range::<[u8], _>((range_start, range_end)) {
            let Some(rest) = key.get(prefix_len..) else {
                break;
            };
            if let Some(slash) = rest.iter().position(|&b| b == b'/') {
                if parent.is_empty() && slash == 0 {
                    // Leading `/` yields two root-parent components in `components()`.
                    out.push(b"");
                    if let Some(after_slash) = rest.get(1..) {
                        let next_name = match after_slash.iter().position(|&b| b == b'/') {
                            Some(next_slash) => after_slash.get(..next_slash).unwrap_or_default(),
                            None => after_slash,
                        };
                        out.push(next_name);
                    }
                    continue;
                }
                if let Some(name) = rest.get(..slash) {
                    out.push(name);
                }
                let child_end = prefix_len.saturating_add(slash);
                if let Some(child_prefix) = key.get(..child_end) {
                    let mut jump = Vec::with_capacity(child_prefix.len().saturating_add(1));
                    jump.extend_from_slice(child_prefix);
                    jump.push(SLASH_NEXT);
                    next_start = Some(jump);
                    break;
                }
            } else {
                out.push(rest);
            }
        }
        match next_start {
            Some(jump) => start_bound = Bound::Included(jump),
            None => break,
        }
    }

    out.sort_unstable();
    out.dedup();
}

/// Incremental Portability_Warnings for paths newly added in `new` relative to
/// `old` (Requirements 10.1, 10.2, 10.9): returns the exact same
/// `(path, problem)` pairs and order as filtering
/// [`portability_warnings`] over all keys of `new` by `!old.contains_key(path)`,
/// while inspecting only the added paths and their touched parent directories.
pub fn portability_warnings_for_added<'a, V>(
    root: &Path,
    old: &BTreeMap<Vec<u8>, V>,
    new: &'a BTreeMap<Vec<u8>, V>,
) -> Vec<(&'a [u8], Problem)> {
    let mut added: Vec<&'a [u8]> = Vec::new();
    let mut old_iter = old.keys().peekable();
    for new_key in new.keys() {
        while let Some(&old_key) = old_iter.peek() {
            if old_key < new_key {
                old_iter.next();
            } else {
                break;
            }
        }
        if old_iter.peek().copied() != Some(new_key) {
            added.push(new_key.as_slice());
        }
    }
    if added.is_empty() {
        return Vec::new();
    }

    let mut touched_parents: HashSet<&'a [u8]> = HashSet::new();
    let mut checked_names: HashSet<&'a [u8]> = HashSet::new();
    let mut bad_names: HashMap<&'a [u8], Problem> = HashMap::new();
    for &path in &added {
        for (parent, name, _) in components(path) {
            touched_parents.insert(parent);
            if checked_names.insert(name) {
                if let Some(problem) = windows_name_problem(name) {
                    bad_names.insert(name, problem);
                }
            }
        }
    }

    let mut losing_prefixes: HashSet<Vec<u8>> = HashSet::new();
    let mut seen_folded: HashSet<Vec<u8>> = HashSet::new();
    let mut siblings: Vec<&'a [u8]> = Vec::new();
    for parent in touched_parents {
        collect_direct_children(new, parent, &mut siblings);
        if siblings.len() < 2 {
            continue;
        }
        seen_folded.clear();
        for &name in &siblings {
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
    for &path in &added {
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

    #[cfg(not(windows))]
    #[test]
    fn non_utf8_length_bytes_are_not_collapsed() {
        assert_eq!(exact_utf16_units(b"a\xffb"), 3);
        assert_eq!(exact_utf16_units(b"\xe2\x82"), 2);
        assert_eq!(exact_utf16_units("\u{1F600}".as_bytes()), 2);
    }

    #[test]
    fn hfs_repository_alias_detects_control_bytes_unicode_folding_and_format_chars() {
        let aliases = [
            // ASCII control ranges ignored by HFS+ FastUnicodeCompare
            ".\x01git",
            ".\x08ord",
            ".\x0egit",
            ".\x1ford",
            ".\x7fgit",
            ".\x7fORD",
            "\x01.\x08g\x0ei\x1ft\x7f",
            // Unicode simple-uppercase folding via `fold` (dotless i U+0131 -> 'I')
            ".\x01g\u{0131}t",
            ".g\u{0131}t",
            // Existing Unicode format-character aliases
            ".g\u{200c}it",
            ".o\u{feff}rd",
            "\u{200e}.GIT",
            ".g\u{206f}i\u{202a}t",
            // Direct case variants
            ".git",
            ".GIT",
            ".ord",
            ".ORD",
        ];
        for alias in aliases {
            assert!(
                is_hfs_repository_alias(alias.as_bytes()),
                "expected alias match for {alias:?}"
            );
        }

        let ordinary = [
            b"readme.md".as_slice(),
            b".gitignore".as_slice(),
            b".ordignore".as_slice(),
            b".gitx".as_slice(),
            b".ordx".as_slice(),
            b"git".as_slice(),
            b"ord".as_slice(),
            b".\x01gitignore".as_slice(),
            b"a\x01b".as_slice(),
            b"notes\x7f.txt".as_slice(),
            // Non-ignorable ASCII control bytes (0x00, 0x09..=0x0D)
            b".\x00git".as_slice(),
            b".\tgit".as_slice(),
            b".\ngit".as_slice(),
            b".\x0bgit".as_slice(),
            b".\x0cgit".as_slice(),
            b".\rgit".as_slice(),
            b". git".as_slice(),
            // Invalid UTF-8
            b".g\xffit".as_slice(),
        ];
        for name in ordinary {
            assert!(
                !is_hfs_repository_alias(name),
                "expected non-alias for {name:?}"
            );
        }
    }
}
