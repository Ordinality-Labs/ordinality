//! Conditional scope blocks (`[when.path "..."]` and `[when.remote "..."]`),
//! tilde/canonical path matching, and bounded subprocess-free Git remote URL
//! extraction for layered preferences.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::error::CliError;
use crate::git_config_parse::{
    logical_lines, split_key_value, strip_comment, unquote, worktree_config_enabled,
};
use crate::repo::bad;
use crate::wc::MAX_GIT_CONFIG_BYTES;

use super::{validate_agent_pref_value, validate_fix_pref_value, validate_raw_value, PrefKey};

/// Predicate selecting when a conditional preference block applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeCondition {
    /// Applies when the repository (or working) path is under this directory prefix.
    Path(String),
    /// Applies when any configured repository remote URL matches this wildcard pattern.
    Remote(String),
}

impl ScopeCondition {
    /// Constructs and validates a `when.path` condition.
    pub fn path(prefix: impl Into<String>) -> Result<Self, CliError> {
        let prefix = prefix.into();
        validate_condition_value("when.path", &prefix)?;
        Ok(Self::Path(prefix))
    }

    /// Constructs and validates a `when.remote` condition.
    pub fn remote(pattern: impl Into<String>) -> Result<Self, CliError> {
        let pattern = pattern.into();
        validate_condition_value("when.remote", &pattern)?;
        Ok(Self::Remote(pattern))
    }

    /// Parses a `[when.path "<prefix>"]` or `[when.remote "<pattern>"]` section header line.
    pub fn parse_header(line: &str) -> Result<Self, CliError> {
        let trimmed = line.trim();
        let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(bad(line, "malformed section header: missing closing ']'"));
        };
        let inner = inner.trim();
        if let Some(rest) = inner.strip_prefix("when.path")
            && rest.starts_with(char::is_whitespace)
        {
            let value = parse_quoted_arg(line, rest.trim())?;
            return Self::path(value);
        }
        if let Some(rest) = inner.strip_prefix("when.remote")
            && rest.starts_with(char::is_whitespace)
        {
            let value = parse_quoted_arg(line, rest.trim())?;
            return Self::remote(value);
        }
        Err(bad(
            line,
            "unknown or malformed section header; expected [when.path \"<prefix>\"] or [when.remote \"<pattern>\"]",
        ))
    }

    /// Renders this condition as a section header line (`[when.path "..."]` or `[when.remote "..."]`).
    pub fn render_header(&self) -> String {
        match self {
            Self::Path(prefix) => format!("[when.path \"{}\"]", escape_quoted(prefix)),
            Self::Remote(pattern) => format!("[when.remote \"{}\"]", escape_quoted(pattern)),
        }
    }

    /// Human-readable scope provenance label without surrounding brackets.
    pub fn label(&self) -> String {
        match self {
            Self::Path(prefix) => format!("when.path \"{}\"", escape_quoted(prefix)),
            Self::Remote(pattern) => format!("when.remote \"{}\"", escape_quoted(pattern)),
        }
    }

    /// Evaluates whether this condition matches `match_path` and `remote_urls`.
    pub fn matches(&self, match_path: Option<&Path>, remote_urls: &[String]) -> bool {
        match self {
            Self::Path(prefix) => {
                let Some(target) = match_path else {
                    return false;
                };
                path_prefix_matches(prefix, target)
            }
            Self::Remote(pattern) => remote_urls
                .iter()
                .any(|url| remote_pattern_matches(pattern, url)),
        }
    }

    /// Evaluates whether this condition matches an already-normalized
    /// `normalized_target` path and `remote_urls`.
    pub(super) fn matches_with_normalized_target(
        &self,
        normalized_target: Option<&Path>,
        remote_urls: &[String],
    ) -> bool {
        match self {
            Self::Path(prefix) => {
                let Some(norm_target) = normalized_target else {
                    return false;
                };
                path_prefix_matches_normalized(prefix, norm_target)
            }
            Self::Remote(pattern) => remote_urls
                .iter()
                .any(|url| remote_pattern_matches(pattern, url)),
        }
    }
}

/// A conditional preference block (`[when.path "..."]` or `[when.remote "..."]`)
/// stored in a user-global preferences file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionalBlock {
    condition: ScopeCondition,
    entries: BTreeMap<PrefKey, String>,
}

impl ConditionalBlock {
    /// Creates an empty conditional block for `condition`.
    pub fn new(condition: ScopeCondition) -> Self {
        Self {
            condition,
            entries: BTreeMap::new(),
        }
    }

    /// The condition predicate for this block.
    pub fn condition(&self) -> &ScopeCondition {
        &self.condition
    }

    /// Whether this block contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up `key` inside this conditional block.
    pub fn get(&self, key: &PrefKey) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    /// Inserts or updates `key` with `value` after raw and domain validation.
    pub fn set(&mut self, key: PrefKey, value: String) -> Result<(), CliError> {
        let key_str = key.as_key_string();
        validate_raw_value(&key_str, &value)?;
        validate_agent_pref_value(&key, &value)?;
        validate_fix_pref_value(&key, &value)?;
        self.entries.insert(key, value);
        Ok(())
    }

    /// Removes `key`, returning its previous value if present.
    pub fn unset(&mut self, key: &PrefKey) -> Option<String> {
        self.entries.remove(key)
    }

    /// Iterates over all entries in this block in deterministic sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (&PrefKey, &str)> {
        self.entries.iter().map(|(k, v)| (k, v.as_str()))
    }

    pub(super) fn insert_parsed(&mut self, key: PrefKey, value: String) -> Option<String> {
        self.entries.insert(key, value)
    }
}

fn validate_condition_value(kind: &str, value: &str) -> Result<(), CliError> {
    if value.trim().is_empty() {
        return Err(bad(kind, "condition pattern cannot be empty"));
    }
    if value.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
        return Err(bad(
            kind,
            "condition pattern cannot contain newlines or NUL bytes",
        ));
    }
    Ok(())
}

fn parse_quoted_arg(line: &str, raw: &str) -> Result<String, CliError> {
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(bad(
            line,
            "section condition argument must be wrapped in double quotes",
        ));
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let Some(next) = chars.next() else {
                return Err(bad(line, "unterminated escape in section header"));
            };
            match next {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                _ => {
                    return Err(bad(
                        line,
                        "unsupported escape sequence in section header (only \\\\ and \\\" are allowed)",
                    ));
                }
            }
        } else if ch == '"' {
            return Err(bad(line, "unescaped quote inside section header"));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn escape_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

/// Expands a leading `~`, `~/`, or `~\` using `HOME` (or `USERPROFILE` on Windows)
/// via `crate::env::var_os`. Returns `None` if `raw` begins with `~` and no home
/// directory environment variable is set.
pub fn expand_tilde_path(raw: &str) -> Option<PathBuf> {
    if raw == "~" {
        return home_dir();
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        return home_dir().map(|home| home.join(rest));
    }
    Some(PathBuf::from(raw))
}

fn home_dir() -> Option<PathBuf> {
    crate::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| crate::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

/// Derives the repository root directory from a `.ord` `repo_dir` path.
pub(super) fn repo_root_from_dir(repo_dir: &Path) -> &Path {
    if repo_dir.file_name() == Some(OsStr::new(".ord")) {
        repo_dir.parent().unwrap_or(repo_dir)
    } else {
        repo_dir
    }
}

/// Returns whether `target` is inside (or equal to) the directory `prefix`,
/// supporting `~` home expansion and canonical path normalization.
pub fn path_prefix_matches(prefix: &str, target: &Path) -> bool {
    let Some(expanded_prefix) = expand_tilde_path(prefix) else {
        return false;
    };
    let norm_target = canonicalize_best_effort(target);
    expanded_prefix_matches_normalized(&expanded_prefix, &norm_target)
}

/// Normalizes a conditional match target once so multiple `[when.path "..."]`
/// blocks can reuse the canonicalized path without repeated filesystem calls.
pub(super) fn normalize_match_target(target: &Path) -> PathBuf {
    canonicalize_best_effort(target)
}

/// Returns whether an already-normalized `norm_target` path is inside (or
/// equal to) `prefix`, supporting `~` home expansion and canonical prefix
/// normalization.
pub(super) fn path_prefix_matches_normalized(prefix: &str, norm_target: &Path) -> bool {
    let Some(expanded_prefix) = expand_tilde_path(prefix) else {
        return false;
    };
    expanded_prefix_matches_normalized(&expanded_prefix, norm_target)
}

fn expanded_prefix_matches_normalized(expanded_prefix: &Path, norm_target: &Path) -> bool {
    let norm_prefix = canonicalize_best_effort(expanded_prefix);

    #[cfg(windows)]
    {
        let mut p_comps = norm_prefix.components();
        let mut t_comps = norm_target.components();
        loop {
            match (p_comps.next(), t_comps.next()) {
                (None, _) => return true,
                (Some(_), None) => return false,
                (Some(pc), Some(tc)) => {
                    if !pc
                        .as_os_str()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&tc.as_os_str().to_string_lossy())
                    {
                        return false;
                    }
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        norm_target.starts_with(&norm_prefix)
    }
}

#[cfg(test)]
thread_local! {
    static CANONICALIZE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_canonicalize_calls() {
    CANONICALIZE_CALLS.with(|c| c.set(0));
}

#[cfg(test)]
pub(super) fn canonicalize_calls() -> usize {
    CANONICALIZE_CALLS.with(std::cell::Cell::get)
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    #[cfg(test)]
    CANONICALIZE_CALLS.with(|c| c.set(c.get().saturating_add(1)));

    if let Ok(canon) = fs::canonicalize(path) {
        return crate::helpers::strip_windows_verbatim_prefix(&canon).into_owned();
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
    };
    let normalized = lexically_normalize(&abs);

    // Canonicalize the longest existing ancestor so symlinked parent directories
    // (such as `/var` -> `/private/var` on macOS) match consistently even when
    // the configured prefix directory does not yet exist on disk.
    let mut existing = normalized.as_path();
    let mut tail: Vec<&OsStr> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            return normalized;
        };
        let Some(parent) = existing.parent() else {
            return normalized;
        };
        tail.push(name);
        existing = parent;
    }
    if let Ok(canon_ancestor) = fs::canonicalize(existing) {
        let mut out = crate::helpers::strip_windows_verbatim_prefix(&canon_ancestor).into_owned();
        for seg in tail.into_iter().rev() {
            out.push(seg);
        }
        return out;
    }
    normalized
}

fn lexically_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Wildcard glob matcher for `when.remote` URL patterns (`*` matches any
/// sequence of characters, `?` matches any single character). Runs in linear
/// time without backtracking blowup.
pub fn remote_pattern_matches(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while let Some(&tc) = txt.get(ti) {
        match pat.get(pi) {
            Some(&'?') => {
                pi = pi.saturating_add(1);
                ti = ti.saturating_add(1);
            }
            Some(&pc) if pc == tc => {
                pi = pi.saturating_add(1);
                ti = ti.saturating_add(1);
            }
            Some(&'*') => {
                star_pi = Some(pi);
                pi = pi.saturating_add(1);
                star_ti = ti;
            }
            _ => {
                if let Some(sp) = star_pi {
                    pi = sp.saturating_add(1);
                    star_ti = star_ti.saturating_add(1);
                    ti = star_ti;
                } else {
                    return false;
                }
            }
        }
    }
    while pat.get(pi) == Some(&'*') {
        pi = pi.saturating_add(1);
    }
    pi == pat.len()
}

/// Reads configured Git remote URLs for `repo_root` directly from the
/// repository's `.git/config` without spawning an external `git` subprocess or
/// making network calls. Returns an empty vector when no colocated Git config
/// exists or cannot be read safely.
pub(super) fn read_repo_remote_urls(repo_root: &Path) -> Vec<String> {
    let Ok(git_dirs) = crate::git_dirs::resolve_git_dirs(repo_root) else {
        return Vec::new();
    };
    let config_path = git_dirs.config_path();
    let Ok(BoundedFile::Bytes(contents)) = read_bounded(&config_path, MAX_GIT_CONFIG_BYTES) else {
        return Vec::new();
    };
    let mut urls = parse_git_remote_urls(&contents);
    if worktree_config_enabled(&contents)
        && let Ok(BoundedFile::Bytes(wt_contents)) =
            read_bounded(&git_dirs.worktree_config_path(), MAX_GIT_CONFIG_BYTES)
    {
        for url in parse_git_remote_urls(&wt_contents) {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    urls
}

/// Extracts all `[remote "<name>"]` `url = ...` values from Git INI config bytes.
pub(super) fn parse_git_remote_urls(contents: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(contents);
    let mut in_remote_section = false;
    let mut urls = Vec::new();

    for line in logical_lines(&text) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            in_remote_section = is_remote_section_header(rest);
            continue;
        }
        if !in_remote_section {
            continue;
        }
        let (key, value) = split_key_value(trimmed);
        if !key.eq_ignore_ascii_case("url") {
            continue;
        }
        if let Some(raw_val) = value {
            let unquoted = unquote(strip_comment(raw_val).trim());
            if !unquoted.is_empty() && !urls.contains(&unquoted) {
                urls.push(unquoted);
            }
        }
    }
    urls
}

fn is_remote_section_header(after_open_bracket: &str) -> bool {
    let Some(header) = after_open_bracket.split(']').next() else {
        return false;
    };
    let header = header.trim();
    // Matches `[remote "origin"]` (case-insensitive `remote` followed by whitespace and quoted subsection).
    let Some((section, rest)) = header.split_once(char::is_whitespace) else {
        return false;
    };
    if !section.eq_ignore_ascii_case("remote") {
        return false;
    }
    let sub = rest.trim();
    sub.starts_with('"') && sub.ends_with('"') && sub.len() >= 2
}
