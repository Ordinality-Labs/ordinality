//! Pure-Rust offline `CODEOWNERS` discovery, parsing, and path matching.
//!
//! Discovers `CODEOWNERS` in standard repository precedence order and evaluates
//! gitignore-style path patterns using last-matching-rule-wins semantics with
//! zero network calls and zero external crate dependencies.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use crate::error::CliError;

/// Default `CODEOWNERS` discovery candidates in precedence order.
pub(crate) const DEFAULT_CANDIDATES: &[&str] = &[
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
    ".gitlab/CODEOWNERS",
];

/// GitLab-preferred `CODEOWNERS` discovery candidates in precedence order.
pub(crate) const GITLAB_CANDIDATES: &[&str] = &[
    ".gitlab/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
    ".github/CODEOWNERS",
];

/// Maximum `CODEOWNERS` file size read from disk (4 MiB).
const MAX_CODEOWNERS_BYTES: u64 = 4 * 1024 * 1024;

/// One parsed rule from a `CODEOWNERS` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeownersRule {
    /// 1-based line number in the `CODEOWNERS` file.
    pub line_number: usize,
    /// Raw pattern text as written in the `CODEOWNERS` file.
    pub pattern: String,
    /// Declared owner handles (empty when the rule unassigns ownership).
    pub owners: Vec<String>,
    /// True when the rule starts with an unescaped `!` negation prefix.
    pub negated: bool,
}

/// Parsed `CODEOWNERS` ruleset loaded from a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Codeowners {
    source_path: String,
    rules: Vec<CodeownersRule>,
}

impl Codeowners {
    /// Discovers and parses the highest-precedence `CODEOWNERS` file in
    /// `repo_root`, returning `Ok(None)` when no `CODEOWNERS` file exists.
    pub fn load_from_repo(repo_root: &Path, prefer_gitlab: bool) -> Result<Option<Self>, CliError> {
        let Some(rel) = discover_codeowners_path(repo_root, prefer_gitlab) else {
            return Ok(None);
        };
        let path = repo_root.join(rel);
        let file = File::open(&path).map_err(|err| CliError::io(&path, err))?;
        let mut bytes = Vec::new();
        file.take(MAX_CODEOWNERS_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|err| CliError::io(&path, err))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CODEOWNERS_BYTES {
            return Err(CliError::corrupt_local_metadata(
                &path,
                "CODEOWNERS file exceeds maximum size of 4 MiB",
            ));
        }
        let content = String::from_utf8_lossy(&bytes);
        Ok(Some(Self::parse(rel, &content)))
    }

    /// Parses `CODEOWNERS` rules from `content`, recording `source_path` as
    /// the repository-relative location of the file.
    pub fn parse(source_path: impl Into<String>, content: &str) -> Self {
        let mut rules = Vec::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line_number = idx.saturating_add(1);
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if let Some(rule) = parse_line(line_number, line) {
                rules.push(rule);
            }
        }
        Self {
            source_path: source_path.into(),
            rules,
        }
    }

    /// Returns the repository-relative path of the discovered `CODEOWNERS` file.
    pub fn source_path(&self) -> &str {
        &self.source_path
    }

    /// Returns all parsed rules in file order.
    pub fn rules(&self) -> &[CodeownersRule] {
        &self.rules
    }

    /// Resolves the effective owning rule for `repo_rel_path` using
    /// last-matching-rule-wins semantics.
    ///
    /// Returns `None` if no rule matches, if the last matching rule is a
    /// negation (`!pattern`), or if the last matching rule declares no owners.
    pub fn owners_for(&self, repo_rel_path: &str) -> Option<&CodeownersRule> {
        let normalized = normalize_repo_path(repo_rel_path);
        if normalized.is_empty() {
            return None;
        }
        let path_segs: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
        if path_segs.is_empty() {
            return None;
        }

        let mut matched: Option<&CodeownersRule> = None;
        for rule in &self.rules {
            let match_pattern = if rule.negated {
                rule.pattern.strip_prefix('!').unwrap_or(&rule.pattern)
            } else {
                &rule.pattern
            };
            if pattern_matches_path(match_pattern, &path_segs) {
                if rule.negated || rule.owners.is_empty() {
                    matched = None;
                } else {
                    matched = Some(rule);
                }
            }
        }
        matched
    }
}

/// Discovers the first existing `CODEOWNERS` candidate path relative to `repo_root`.
pub(crate) fn discover_codeowners_path(
    repo_root: &Path,
    prefer_gitlab: bool,
) -> Option<&'static str> {
    let candidates = if prefer_gitlab {
        GITLAB_CANDIDATES
    } else {
        DEFAULT_CANDIDATES
    };
    for rel in candidates {
        if fs::metadata(repo_root.join(rel))
            .map(|m| m.is_file())
            .unwrap_or(false)
        {
            return Some(*rel);
        }
    }
    None
}

fn parse_line(line_number: usize, line: &str) -> Option<CodeownersRule> {
    let trimmed_start = line.trim_start_matches([' ', '\t']);
    if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
        return None;
    }

    let (pattern, rest) = split_pattern_and_rest(trimmed_start);
    if pattern.is_empty() {
        return None;
    }

    let negated = pattern.starts_with('!');
    let mut owners = Vec::new();
    for token in rest.split_ascii_whitespace() {
        if token.starts_with('#') {
            break;
        }
        if !owners.iter().any(|existing| existing == token) {
            owners.push(token.to_owned());
        }
    }

    Some(CodeownersRule {
        line_number,
        pattern,
        owners,
        negated,
    })
}

/// Splits a trimmed `CODEOWNERS` line into its pattern token (preserving
/// backslash-escaped whitespace such as `\ `) and the remaining owner text.
fn split_pattern_and_rest(line: &str) -> (String, &str) {
    let mut pattern = String::new();
    let mut escaped = false;
    for (byte_idx, ch) in line.char_indices() {
        if escaped {
            pattern.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            pattern.push(ch);
            escaped = true;
            continue;
        }
        if ch == ' ' || ch == '\t' {
            let rest = line.get(byte_idx..).unwrap_or("");
            return (pattern, rest);
        }
        pattern.push(ch);
    }
    (pattern, "")
}

fn normalize_repo_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut s = replaced.as_str();
    loop {
        if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else {
            break;
        }
    }
    s.trim_end_matches('/').to_owned()
}

fn pattern_matches_path(pattern: &str, path_segs: &[&str]) -> bool {
    if pattern.is_empty() {
        return false;
    }

    let dir_only = has_unescaped_trailing_slash(pattern);
    let trimmed_end = if dir_only {
        pattern.strip_suffix('/').unwrap_or(pattern)
    } else {
        pattern
    };
    if trimmed_end.is_empty() {
        return false;
    }

    let leading_slash = trimmed_end.starts_with('/');
    let body = trimmed_end.strip_prefix('/').unwrap_or(trimmed_end);
    if body.is_empty() {
        return false;
    }

    let pat_segs = split_pattern_segments(body);
    if pat_segs.is_empty() {
        return false;
    }

    let has_internal_slash = pat_segs.len() > 1;
    let anchored = leading_slash || has_internal_slash;

    if dir_only {
        // Directory-only rule (e.g. `docs/` or `/build/logs/`): matches files
        // strictly beneath a matching directory prefix, never a file at that
        // exact path.
        if path_segs.len() < 2 {
            return false;
        }
        let dir_count = path_segs.len().saturating_sub(1);
        if anchored {
            for prefix_len in 1..=dir_count {
                if let Some(prefix) = path_segs.get(..prefix_len)
                    && segments_match(&pat_segs, prefix, false)
                {
                    return true;
                }
            }
            false
        } else {
            // Single-segment unanchored directory rule (e.g. `apps/`): matches
            // any ancestor directory segment at any depth.
            let Some(first_pat) = pat_segs.first() else {
                return false;
            };
            path_segs
                .get(..dir_count)
                .is_some_and(|dirs| dirs.iter().any(|dir| segment_matches(first_pat, dir)))
        }
    } else if anchored {
        let trailing_globstar =
            pat_segs.len() > 1 && pat_segs.last().is_some_and(|last| last == "**");
        segments_match(&pat_segs, path_segs, trailing_globstar)
    } else {
        // Single-segment unanchored file rule (e.g. `*.rs`, `Makefile`, `*`).
        let Some(first_pat) = pat_segs.first() else {
            return false;
        };
        if first_pat == "**" || first_pat == "*" {
            return true;
        }
        path_segs
            .last()
            .is_some_and(|file_name| segment_matches(first_pat, file_name))
    }
}

fn has_unescaped_trailing_slash(pattern: &str) -> bool {
    if !pattern.ends_with('/') {
        return false;
    }
    let without_slash = pattern.strip_suffix('/').unwrap_or("");
    let trailing_backslashes = without_slash
        .chars()
        .rev()
        .take_while(|&c| c == '\\')
        .count();
    trailing_backslashes % 2 == 0
}

fn split_pattern_segments(body: &str) -> Vec<String> {
    let mut segs = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in body.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            current.push(ch);
            escaped = true;
            continue;
        }
        if ch == '/' {
            if !current.is_empty() {
                segs.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        segs.push(current);
    }
    segs
}

/// Dynamic-programming matcher over path segments supporting `**` globstars.
///
/// When `trailing_globstar_non_empty` is true (e.g. `docs/**`), the final `**`
/// segment must consume at least one path segment so `docs/**` matches files
/// inside `docs/` but not a file literally named `docs`.
fn segments_match(
    pat_segs: &[String],
    path_segs: &[&str],
    trailing_globstar_non_empty: bool,
) -> bool {
    let m = pat_segs.len();
    let n = path_segs.len();
    let cols = n.saturating_add(1);
    let mut prev = vec![false; cols];
    if let Some(slot) = prev.get_mut(0) {
        *slot = true;
    }

    for (i, pat) in pat_segs.iter().enumerate() {
        let mut curr = vec![false; cols];
        let is_last_pat = i.saturating_add(1) == m;
        if pat == "**" {
            let mut seen_true = false;
            for j in 0..=n {
                let prev_j = prev.get(j).copied().unwrap_or(false);
                if trailing_globstar_non_empty && is_last_pat {
                    if let Some(slot) = curr.get_mut(j) {
                        *slot = seen_true;
                    }
                    if prev_j {
                        seen_true = true;
                    }
                } else {
                    if prev_j {
                        seen_true = true;
                    }
                    if let Some(slot) = curr.get_mut(j) {
                        *slot = seen_true;
                    }
                }
            }
        } else {
            for j in 1..=n {
                let prev_diag = prev.get(j.saturating_sub(1)).copied().unwrap_or(false);
                let text_seg = path_segs.get(j.saturating_sub(1)).copied().unwrap_or("");
                if prev_diag
                    && segment_matches(pat, text_seg)
                    && let Some(slot) = curr.get_mut(j)
                {
                    *slot = true;
                }
            }
        }
        prev = curr;
    }

    prev.get(n).copied().unwrap_or(false)
}

#[derive(Debug, Clone)]
enum SegToken {
    Star,
    AnyChar,
    Literal(char),
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
}

#[derive(Debug, Clone, Copy)]
enum ClassItem {
    Single(char),
    Range(char, char),
}

impl ClassItem {
    fn matches(self, ch: char) -> bool {
        match self {
            Self::Single(c) => ch == c,
            Self::Range(start, end) => start <= ch && ch <= end,
        }
    }
}

fn tokenize_segment(pat: &str) -> Vec<SegToken> {
    let chars: Vec<char> = pat.chars().collect();
    let len = chars.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < len {
        let Some(&ch) = chars.get(i) else {
            break;
        };
        match ch {
            '\\' => {
                if let Some(&next) = chars.get(i.saturating_add(1)) {
                    tokens.push(SegToken::Literal(next));
                    i = i.saturating_add(2);
                } else {
                    tokens.push(SegToken::Literal('\\'));
                    i = i.saturating_add(1);
                }
            }
            '*' => {
                if !matches!(tokens.last(), Some(SegToken::Star)) {
                    tokens.push(SegToken::Star);
                }
                i = i.saturating_add(1);
            }
            '?' => {
                tokens.push(SegToken::AnyChar);
                i = i.saturating_add(1);
            }
            '[' => {
                if let Some((token, next_i)) = parse_char_class(&chars, i) {
                    tokens.push(token);
                    i = next_i;
                } else {
                    tokens.push(SegToken::Literal('['));
                    i = i.saturating_add(1);
                }
            }
            other => {
                tokens.push(SegToken::Literal(other));
                i = i.saturating_add(1);
            }
        }
    }
    tokens
}

fn parse_char_class(chars: &[char], open_idx: usize) -> Option<(SegToken, usize)> {
    let len = chars.len();
    let mut i = open_idx.saturating_add(1);
    if i >= len {
        return None;
    }

    let negated = matches!(chars.get(i), Some('!' | '^'));
    if negated {
        i = i.saturating_add(1);
    }

    let mut items = Vec::new();
    let start_items = i;
    while i < len {
        let &ch = chars.get(i)?;
        if ch == ']' && i > start_items {
            return Some((SegToken::Class { negated, items }, i.saturating_add(1)));
        }
        let item_char = if ch == '\\' {
            if let Some(&escaped) = chars.get(i.saturating_add(1)) {
                i = i.saturating_add(2);
                escaped
            } else {
                return None;
            }
        } else {
            i = i.saturating_add(1);
            ch
        };

        if matches!(chars.get(i), Some('-'))
            && let Some(&after_dash) = chars.get(i.saturating_add(1))
            && after_dash != ']'
        {
            i = i.saturating_add(1);
            let end_char = if after_dash == '\\' {
                if let Some(&escaped) = chars.get(i.saturating_add(1)) {
                    i = i.saturating_add(2);
                    escaped
                } else {
                    return None;
                }
            } else {
                i = i.saturating_add(1);
                after_dash
            };
            items.push(ClassItem::Range(item_char, end_char));
        } else {
            items.push(ClassItem::Single(item_char));
        }
    }
    None
}

/// Iterative DP matcher for a single path segment (no `/`).
fn segment_matches(pat: &str, text: &str) -> bool {
    let tokens = tokenize_segment(pat);
    let text_chars: Vec<char> = text.chars().collect();
    let n = text_chars.len();
    let cols = n.saturating_add(1);

    let mut prev = vec![false; cols];
    if let Some(slot) = prev.get_mut(0) {
        *slot = true;
    }

    for token in &tokens {
        let mut curr = vec![false; cols];
        match token {
            SegToken::Star => {
                let mut seen_true = false;
                for j in 0..=n {
                    if prev.get(j).copied().unwrap_or(false) {
                        seen_true = true;
                    }
                    if let Some(slot) = curr.get_mut(j) {
                        *slot = seen_true;
                    }
                }
            }
            SegToken::AnyChar => {
                for j in 1..=n {
                    if prev.get(j.saturating_sub(1)).copied().unwrap_or(false)
                        && let Some(slot) = curr.get_mut(j)
                    {
                        *slot = true;
                    }
                }
            }
            SegToken::Literal(expected) => {
                for j in 1..=n {
                    if prev.get(j.saturating_sub(1)).copied().unwrap_or(false)
                        && text_chars.get(j.saturating_sub(1)) == Some(expected)
                        && let Some(slot) = curr.get_mut(j)
                    {
                        *slot = true;
                    }
                }
            }
            SegToken::Class { negated, items } => {
                for j in 1..=n {
                    if prev.get(j.saturating_sub(1)).copied().unwrap_or(false)
                        && let Some(&ch) = text_chars.get(j.saturating_sub(1))
                    {
                        let matched_any = items.iter().any(|item| item.matches(ch));
                        let ok = if *negated { !matched_any } else { matched_any };
                        if ok && let Some(slot) = curr.get_mut(j) {
                            *slot = true;
                        }
                    }
                }
            }
        }
        prev = curr;
    }

    prev.get(n).copied().unwrap_or(false)
}
