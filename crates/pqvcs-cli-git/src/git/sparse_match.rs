//! Target-tree sparse-checkout rule matcher evaluating
//! `<git_dir>/info/sparse-checkout` in both cone and non-cone modes.

use std::borrow::Cow;
use std::collections::HashSet;
use std::io::ErrorKind;

use pqvcs_cli_core::wc::ignore::IgnoreRules;
use pqvcs_cli_core::wc::MAX_EXCLUDE_FILE_BYTES;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::binary::Git;
use super::config::GitConfig;

/// Evaluates whether a repository-relative target path is included by Git's
/// active sparse-checkout rules (`<git_dir>/info/sparse-checkout`).
#[derive(Debug)]
pub struct SparseCheckoutMatcher {
    mode: MatchMode,
}

#[derive(Debug)]
enum MatchMode {
    /// Sparse checkout is disabled or no pattern file exists: all paths match.
    MatchAll,
    /// Git cone-mode sparse checkout (`core.sparseCheckoutCone = true` with
    /// valid cone patterns).
    Cone {
        /// Directories whose immediate file children are included (empty slice
        /// represents the repository root).
        parent_dirs: HashSet<Vec<u8>>,
        /// Directories whose entire subtrees are included recursively.
        recursive_dirs: HashSet<Vec<u8>>,
        /// Strict non-empty ancestor directories of all `parent_dirs` and
        /// `recursive_dirs`, precomputed for `O(path depth)` pruning.
        ancestor_dirs: HashSet<Vec<u8>>,
        ignore_case: bool,
    },
    /// Git non-cone (gitignore-style) sparse checkout.
    NonCone { rules: IgnoreRules },
}

impl SparseCheckoutMatcher {
    /// Loads the active sparse-checkout rules for `git` and `cfg`.
    ///
    /// When `core.sparseCheckout` is `false` or `<git_dir>/info/sparse-checkout`
    /// does not exist, returns a matcher that includes every path.
    pub fn load(git: &Git, cfg: &GitConfig) -> Result<Self, CliError> {
        if !cfg.sparse_checkout {
            return Ok(Self {
                mode: MatchMode::MatchAll,
            });
        }
        let Some(bytes) = read_sparse_checkout_file(git)? else {
            return Ok(Self {
                mode: MatchMode::MatchAll,
            });
        };
        let cone_mode = cfg.sparse_checkout_cone.unwrap_or(false);
        Ok(Self::from_bytes(&bytes, cone_mode, cfg.ignorecase))
    }

    /// Projects the sparse-checkout matcher that `git sparse-checkout set` will
    /// activate for `paths` (normalizing `\` separators to `/` and respecting
    /// `core.sparseCheckoutCone` and `cfg.ignorecase`).
    pub fn project_set(
        _git: &Git,
        cfg: &GitConfig,
        no_cone: bool,
        paths: &[String],
    ) -> Result<Self, CliError> {
        let cone_mode = if no_cone {
            false
        } else {
            cfg.sparse_checkout_cone.unwrap_or(true)
        };
        Ok(Self::from_set_paths(paths, cone_mode, cfg.ignorecase))
    }

    /// Projects the sparse-checkout matcher that `git sparse-checkout add` will
    /// activate by combining `paths` (with `\` normalized to `/`) with any
    /// existing `<git_dir>/info/sparse-checkout` rules.
    pub fn project_add(git: &Git, cfg: &GitConfig, paths: &[String]) -> Result<Self, CliError> {
        let existing = read_sparse_checkout_file(git)?;
        let cone_mode = cfg.sparse_checkout_cone.unwrap_or(true);
        Ok(Self::from_add_paths(
            existing.as_deref(),
            paths,
            cone_mode,
            cfg.ignorecase,
        ))
    }

    /// Builds a projected matcher for `set` from raw CLI `paths`.
    pub fn from_set_paths(paths: &[String], cone_mode: bool, ignore_case: bool) -> Self {
        if cone_mode {
            let mut cone = ConePatterns::root_only();
            if insert_cone_paths(&mut cone, paths, ignore_case) {
                return Self {
                    mode: MatchMode::MatchAll,
                };
            }
            return Self {
                mode: cone.into_match_mode(ignore_case),
            };
        }
        Self::from_non_cone_lines(None, paths, ignore_case)
    }

    /// Builds a projected matcher for `add` by combining `existing`
    /// `<git_dir>/info/sparse-checkout` bytes (if any) with incoming `paths`.
    pub fn from_add_paths(
        existing: Option<&[u8]>,
        paths: &[String],
        cone_mode: bool,
        ignore_case: bool,
    ) -> Self {
        if cone_mode {
            let base = match existing.filter(|bytes| has_active_rule_line(bytes)) {
                Some(bytes) => parse_cone_patterns(bytes, ignore_case),
                None => Some(ConePatterns::root_only()),
            };
            if let Some(mut cone) = base {
                cone.parent_dirs.insert(Vec::new());
                if insert_cone_paths(&mut cone, paths, ignore_case) {
                    return Self {
                        mode: MatchMode::MatchAll,
                    };
                }
                return Self {
                    mode: cone.into_match_mode(ignore_case),
                };
            }
        }
        Self::from_non_cone_lines(existing, paths, ignore_case)
    }

    fn from_non_cone_lines(existing: Option<&[u8]>, paths: &[String], ignore_case: bool) -> Self {
        let mut combined = Vec::new();
        if let Some(bytes) = existing {
            combined.extend_from_slice(bytes);
            if !bytes.is_empty() && !bytes.ends_with(b"\n") {
                combined.push(b'\n');
            }
        }
        for raw in paths {
            let normalized = raw.replace('\\', "/");
            combined.extend_from_slice(normalized.as_bytes());
            combined.push(b'\n');
        }
        let mut rules = IgnoreRules::with_ignore_case(ignore_case);
        rules.add_file(b"", &combined);
        Self {
            mode: MatchMode::NonCone { rules },
        }
    }

    /// Builds a matcher directly from `<git_dir>/info/sparse-checkout` bytes.
    pub fn from_bytes(bytes: &[u8], cone_mode: bool, ignore_case: bool) -> Self {
        if cone_mode && let Some(cone) = parse_cone_patterns(bytes, ignore_case) {
            return Self {
                mode: cone.into_match_mode(ignore_case),
            };
        }
        let mut rules = IgnoreRules::with_ignore_case(ignore_case);
        rules.add_file(b"", bytes);
        Self {
            mode: MatchMode::NonCone { rules },
        }
    }

    /// Returns `true` if `path` (`/`-separated, repository-relative, no leading
    /// `/`) is included in the active sparse checkout.
    pub fn matches(&self, path: &[u8]) -> bool {
        let path = path.strip_prefix(b"/").unwrap_or(path);
        if path.is_empty() {
            return false;
        }
        match &self.mode {
            MatchMode::MatchAll => true,
            MatchMode::Cone {
                parent_dirs,
                recursive_dirs,
                ancestor_dirs: _,
                ignore_case,
            } => matches_cone(path, parent_dirs, recursive_dirs, *ignore_case),
            MatchMode::NonCone { rules } => matches_non_cone(path, rules),
        }
    }

    /// Returns `true` if a tree walk may find matching files inside `dir`
    /// (`/`-separated, repository-relative directory path).
    ///
    /// In cone mode, returns `true` for cone `parent_dirs`, `recursive_dirs`,
    /// ancestors leading to them, and descendants of `recursive_dirs` (with
    /// `ignore_case` folding). In non-cone and match-all modes, always returns
    /// `true` because arbitrary patterns (e.g. `*.rs`) can match at any depth.
    pub fn may_match_dir(&self, dir: &[u8]) -> bool {
        let dir = dir.strip_prefix(b"/").unwrap_or(dir);
        let dir = dir.strip_suffix(b"/").unwrap_or(dir);
        if dir.is_empty() {
            return true;
        }
        match &self.mode {
            MatchMode::MatchAll | MatchMode::NonCone { .. } => true,
            MatchMode::Cone {
                parent_dirs,
                recursive_dirs,
                ancestor_dirs,
                ignore_case,
            } => may_match_cone_dir(
                dir,
                parent_dirs,
                recursive_dirs,
                ancestor_dirs,
                *ignore_case,
            ),
        }
    }
}

fn read_sparse_checkout_file(git: &Git) -> Result<Option<Vec<u8>>, CliError> {
    let path = git.sparse_checkout_path();
    match read_bounded(&path, MAX_EXCLUDE_FILE_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(Some(bytes)),
        Ok(BoundedFile::NotFound) => Ok(None),
        Ok(BoundedFile::NotRegular) => Err(CliError::GitData(
            "sparse-checkout path is not a regular file",
        )),
        Ok(BoundedFile::TooLarge) => {
            Err(CliError::GitData("sparse-checkout file exceeds size limit"))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CliError::io(&path, err)),
    }
}

fn has_active_rule_line(bytes: &[u8]) -> bool {
    bytes.split(|&b| b == b'\n').any(|raw| {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        !line.is_empty() && !line.starts_with(b"#")
    })
}

fn may_match_cone_dir(
    dir: &[u8],
    parent_dirs: &HashSet<Vec<u8>>,
    recursive_dirs: &HashSet<Vec<u8>>,
    ancestor_dirs: &HashSet<Vec<u8>>,
    ignore_case: bool,
) -> bool {
    let folded = fold_dir(dir, ignore_case);
    let bytes = folded.as_ref();
    if parent_dirs.contains(bytes)
        || recursive_dirs.contains(bytes)
        || ancestor_dirs.contains(bytes)
    {
        return true;
    }
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'/'
            && let Some(prefix) = bytes.get(..idx)
            && !prefix.is_empty()
            && recursive_dirs.contains(prefix)
        {
            return true;
        }
    }
    false
}

/// Inserts normalized cone directory `paths` into `cone`, adding strict
/// ancestor directories to `parent_dirs` and target directories to
/// `recursive_dirs`. Returns `true` if any path resolves to the repository
/// root (meaning all paths match).
fn insert_cone_paths(cone: &mut ConePatterns, paths: &[String], ignore_case: bool) -> bool {
    for raw in paths {
        let normalized = raw.replace('\\', "/");
        let segments: Vec<&str> = normalized
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if segments.is_empty() {
            return true;
        }
        let mut prefix = Vec::new();
        for (idx, seg) in segments.iter().enumerate() {
            if !prefix.is_empty() {
                prefix.push(b'/');
            }
            prefix.extend_from_slice(seg.as_bytes());
            let key = fold_dir(&prefix, ignore_case).into_owned();
            if idx.saturating_add(1) == segments.len() {
                cone.recursive_dirs.insert(key);
            } else {
                cone.parent_dirs.insert(key);
            }
        }
    }
    false
}

fn fold_dir(dir: &[u8], ignore_case: bool) -> Cow<'_, [u8]> {
    if ignore_case && dir.iter().any(u8::is_ascii_uppercase) {
        Cow::Owned(dir.iter().map(u8::to_ascii_lowercase).collect())
    } else {
        Cow::Borrowed(dir)
    }
}

fn matches_cone(
    path: &[u8],
    parent_dirs: &HashSet<Vec<u8>>,
    recursive_dirs: &HashSet<Vec<u8>>,
    ignore_case: bool,
) -> bool {
    let folded = fold_dir(path, ignore_case);
    let bytes = folded.as_ref();
    // Check every ancestor directory prefix against `recursive_dirs`.
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'/'
            && let Some(prefix) = bytes.get(..idx)
            && !prefix.is_empty()
            && recursive_dirs.contains(prefix)
        {
            return true;
        }
    }
    // Check the immediate parent directory against `parent_dirs` (empty slice
    // represents root files).
    let immediate_parent = match bytes.iter().rposition(|&b| b == b'/') {
        Some(idx) => bytes.get(..idx).unwrap_or_default(),
        None => b"",
    };
    parent_dirs.contains(immediate_parent)
}

fn matches_non_cone(path: &[u8], rules: &IgnoreRules) -> bool {
    if let Some(included) = rules.root_verdict(path, false) {
        return included;
    }
    for idx in (0..path.len()).rev() {
        if path.get(idx) == Some(&b'/')
            && let Some(parent) = path.get(..idx)
            && !parent.is_empty()
            && let Some(included) = rules.root_verdict(parent, true)
        {
            return included;
        }
    }
    false
}

struct ConePatterns {
    parent_dirs: HashSet<Vec<u8>>,
    recursive_dirs: HashSet<Vec<u8>>,
}

impl ConePatterns {
    fn root_only() -> Self {
        let mut parent_dirs = HashSet::new();
        parent_dirs.insert(Vec::new());
        Self {
            parent_dirs,
            recursive_dirs: HashSet::new(),
        }
    }

    fn into_match_mode(self, ignore_case: bool) -> MatchMode {
        let mut ancestor_dirs = HashSet::new();
        for dir in self.parent_dirs.iter().chain(self.recursive_dirs.iter()) {
            for (idx, &byte) in dir.iter().enumerate() {
                if byte == b'/'
                    && let Some(prefix) = dir.get(..idx)
                    && !prefix.is_empty()
                {
                    ancestor_dirs.insert(prefix.to_vec());
                }
            }
        }
        MatchMode::Cone {
            parent_dirs: self.parent_dirs,
            recursive_dirs: self.recursive_dirs,
            ancestor_dirs,
            ignore_case,
        }
    }
}

/// Parses Git cone-mode sparse-checkout patterns (`/*`, `!/*/`, `/dir/`,
/// `!/dir/*/`). Returns `None` if any non-empty, non-comment line does not
/// conform to cone syntax so the caller can fall back to non-cone matching.
fn parse_cone_patterns(bytes: &[u8], ignore_case: bool) -> Option<ConePatterns> {
    let mut parent_dirs = HashSet::new();
    let mut recursive_dirs = HashSet::new();
    let mut saw_root_star = false;
    let mut saw_root_neg_dir = false;
    let mut saw_any_rule = false;

    for raw_line in bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        saw_any_rule = true;
        if line == b"/*" {
            saw_root_star = true;
            continue;
        }
        if line == b"!/*/" {
            saw_root_neg_dir = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix(b"!/") {
            let dir = rest.strip_suffix(b"/*/")?;
            if dir.is_empty() || !is_cone_dir_literal(dir) {
                return None;
            }
            let unescaped = unescape_cone_dir(dir)?;
            let key = fold_dir(&unescaped, ignore_case).into_owned();
            recursive_dirs.remove(&key);
            parent_dirs.insert(key);
            continue;
        }
        if let Some(rest) = line.strip_prefix(b"/") {
            let dir = rest.strip_suffix(b"/")?;
            if dir.is_empty() || !is_cone_dir_literal(dir) {
                return None;
            }
            let unescaped = unescape_cone_dir(dir)?;
            let key = fold_dir(&unescaped, ignore_case).into_owned();
            if !parent_dirs.contains(&key) {
                recursive_dirs.insert(key);
            }
            continue;
        }
        return None;
    }

    if !saw_any_rule {
        return None;
    }
    if saw_root_star && saw_root_neg_dir {
        parent_dirs.insert(Vec::new());
    } else if saw_root_star {
        // `/*` without `!/*/` matches everything — fall back to non-cone.
        return None;
    }
    Some(ConePatterns {
        parent_dirs,
        recursive_dirs,
    })
}

fn is_cone_dir_literal(bytes: &[u8]) -> bool {
    let mut escaped = false;
    for &b in bytes {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if matches!(b, b'*' | b'?' | b'[') {
            return false;
        }
    }
    !escaped
}

fn unescape_cone_dir(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            let next_idx = i.checked_add(1)?;
            let &escaped = bytes.get(next_idx)?;
            out.push(escaped);
            i = next_idx.checked_add(1)?;
        } else {
            out.push(b);
            i = i.checked_add(1)?;
        }
    }
    Some(out)
}
