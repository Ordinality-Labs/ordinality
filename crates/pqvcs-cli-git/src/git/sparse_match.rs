//! Target-tree sparse-checkout rule matcher evaluating
//! `<git_dir>/info/sparse-checkout` in both cone and non-cone modes.

use std::collections::HashSet;
use std::ffi::OsStr;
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
        let path = git.sparse_checkout_path();
        let bytes = match read_bounded(&path, MAX_EXCLUDE_FILE_BYTES) {
            Ok(BoundedFile::Bytes(bytes)) => bytes,
            Ok(BoundedFile::NotFound) => {
                return Ok(Self {
                    mode: MatchMode::MatchAll,
                });
            }
            Ok(BoundedFile::NotRegular) => {
                return Err(CliError::GitData(
                    "sparse-checkout path is not a regular file",
                ));
            }
            Ok(BoundedFile::TooLarge) => {
                return Err(CliError::GitData("sparse-checkout file exceeds size limit"));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    mode: MatchMode::MatchAll,
                });
            }
            Err(err) => return Err(CliError::io(&path, err)),
        };
        let cone_mode = read_sparse_checkout_cone(git);
        Ok(Self::from_bytes(&bytes, cone_mode, cfg.ignorecase))
    }

    /// Builds a matcher directly from `<git_dir>/info/sparse-checkout` bytes.
    pub fn from_bytes(bytes: &[u8], cone_mode: bool, ignore_case: bool) -> Self {
        if cone_mode && let Some(cone) = parse_cone_patterns(bytes, ignore_case) {
            return Self {
                mode: MatchMode::Cone {
                    parent_dirs: cone.parent_dirs,
                    recursive_dirs: cone.recursive_dirs,
                    ignore_case,
                },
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
                ignore_case,
            } => matches_cone(path, parent_dirs, recursive_dirs, *ignore_case),
            MatchMode::NonCone { rules } => matches_non_cone(path, rules),
        }
    }
}

fn read_sparse_checkout_cone(git: &Git) -> bool {
    match git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--bool"),
            OsStr::new("--get"),
            OsStr::new("core.sparseCheckoutCone"),
        ],
        b"",
    ) {
        Ok(out) => out.trim_ascii().eq_ignore_ascii_case(b"true"),
        Err(_) => false,
    }
}

fn fold_dir(dir: &[u8], ignore_case: bool) -> Vec<u8> {
    if ignore_case {
        dir.iter().map(u8::to_ascii_lowercase).collect()
    } else {
        dir.to_vec()
    }
}

fn matches_cone(
    path: &[u8],
    parent_dirs: &HashSet<Vec<u8>>,
    recursive_dirs: &HashSet<Vec<u8>>,
    ignore_case: bool,
) -> bool {
    // Check every ancestor directory prefix against `recursive_dirs`.
    for (idx, &byte) in path.iter().enumerate() {
        if byte == b'/'
            && let Some(prefix) = path.get(..idx)
            && !prefix.is_empty()
            && recursive_dirs.contains(&fold_dir(prefix, ignore_case))
        {
            return true;
        }
    }
    // Check the immediate parent directory against `parent_dirs` (empty slice
    // represents root files).
    let immediate_parent = match path.iter().rposition(|&b| b == b'/') {
        Some(idx) => path.get(..idx).unwrap_or_default(),
        None => b"",
    };
    parent_dirs.contains(&fold_dir(immediate_parent, ignore_case))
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
            let key = fold_dir(&unescaped, ignore_case);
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
            let key = fold_dir(&unescaped, ignore_case);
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
