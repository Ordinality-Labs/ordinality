//! Case-folding and Unicode normalization rules for volume name comparison.

use unicode_normalization::UnicodeNormalization;

/// Folds each character to its Unicode simple uppercase: the character's
/// `to_uppercase` when that is exactly one character, otherwise the character
/// itself (Requirements 2.9, 10.1).
///
/// Delegates to [`pqvcs_path_guard::fold`] so kernel, CLI, and server crates
/// share one canonical implementation.
pub fn fold(name: &str) -> String {
    pqvcs_path_guard::fold(name)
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
        if name.is_ascii() {
            return if self.case {
                name.to_ascii_uppercase()
            } else {
                name.to_vec()
            };
        }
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

    /// Writes [`Self::key`] for `name` into `out`, clearing any previous
    /// contents so callers can reuse one buffer without extra heap allocations
    /// for ASCII names.
    pub fn key_into(self, name: &[u8], out: &mut Vec<u8>) {
        out.clear();
        if name.is_ascii() {
            out.extend_from_slice(name);
            if self.case {
                out.make_ascii_uppercase();
            }
            return;
        }
        out.extend_from_slice(&self.key(name));
    }

    /// The comparison key of a `/`-separated `path`: folds each component with
    /// [`Self::key`] and joins the folded components with `/`.
    ///
    /// Empty input returns an empty `Vec<u8>`, and leading, trailing, or
    /// repeated `/` separators are preserved at the same positions as
    /// `path.split(|&b| b == b'/')`.
    pub fn path_key(self, path: &[u8]) -> Vec<u8> {
        if !self.any() {
            return path.to_vec();
        }
        if path.is_ascii() {
            return if self.case {
                path.to_ascii_uppercase()
            } else {
                path.to_vec()
            };
        }
        let mut out = Vec::with_capacity(path.len());
        for (i, comp) in path.split(|&b| b == b'/').enumerate() {
            if i > 0 {
                out.push(b'/');
            }
            if comp.is_ascii() {
                if self.case {
                    out.extend(comp.iter().map(u8::to_ascii_uppercase));
                } else {
                    out.extend_from_slice(comp);
                }
            } else {
                out.extend_from_slice(&self.key(comp));
            }
        }
        out
    }
}
