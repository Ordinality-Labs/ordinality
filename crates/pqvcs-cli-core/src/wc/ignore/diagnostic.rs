//! Diagnostic ignore-rule provenance lookup for `ord file check-ignore`.
//!
//! Kept separate from [`super::IgnoreRules`] so hot-path working-copy scanning
//! never allocates or retains line numbers or raw pattern text.

use std::collections::HashMap;
use std::path::PathBuf;

use super::pattern::{file_patterns_with_lines, FoldedBytes, Pattern, SegsBuf};
use super::ExcludeSource;

/// Origin file of a matching ignore rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IgnoreMatchSource {
    /// A `.gitignore` file at the repository-relative path (e.g. `.gitignore`
    /// or `src/.gitignore`).
    Gitignore(Vec<u8>),
    /// The repository's `.git/info/exclude`.
    InfoExclude,
    /// A user/system `core.excludesFile` path.
    ExcludesFile(PathBuf),
}

impl IgnoreMatchSource {
    /// Formats the source for display or JSON output.
    pub fn display_path(&self) -> String {
        match self {
            Self::Gitignore(path) => crate::display::escape(path),
            Self::InfoExclude => ".git/info/exclude".to_owned(),
            Self::ExcludesFile(path) => path.display().to_string(),
        }
    }
}

/// Detailed provenance for the winning ignore rule that matched a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoreRuleMatch {
    /// Source file containing the winning rule.
    pub source: IgnoreMatchSource,
    /// 1-based line number within `source`.
    pub line: usize,
    /// Raw pattern text from the matching line (without trailing CR/LF).
    pub pattern: String,
    /// Whether the matching rule was negated (`!pattern`).
    pub negated: bool,
    /// Effective ignore verdict (`true` when ignored, `false` when negated).
    pub ignored: bool,
    /// The repository-relative path that matched the rule (either the queried
    /// path itself or an ignored ancestor directory).
    pub matched_path: Vec<u8>,
}

#[derive(Debug, Clone)]
struct TracedRule {
    line: usize,
    raw: String,
    pattern: Pattern,
}

#[derive(Debug, Clone, Default)]
struct TracedLayer {
    source: Option<IgnoreMatchSource>,
    rules: Vec<TracedRule>,
}

impl TracedLayer {
    fn new(source: IgnoreMatchSource) -> Self {
        Self {
            source: Some(source),
            rules: Vec::new(),
        }
    }

    fn extend(&mut self, contents: &[u8]) {
        for (line, raw_bytes, pattern) in file_patterns_with_lines(contents) {
            let raw = String::from_utf8_lossy(raw_bytes).into_owned();
            self.rules.push(TracedRule { line, raw, pattern });
        }
    }

    fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    fn match_path(
        &self,
        rel: &[u8],
        basename: &[u8],
        has_slash: bool,
        is_dir: bool,
        ignore_case: bool,
        full_path: &[u8],
    ) -> Option<IgnoreRuleMatch> {
        let source = self.source.as_ref()?;
        let mut segs_buf: Option<SegsBuf<'_>> = None;
        for rule in self.rules.iter().rev() {
            if !is_dir && rule.pattern.dir_only {
                continue;
            }
            if rule
                .pattern
                .matches(rel, basename, has_slash, &mut segs_buf, ignore_case)
            {
                return Some(IgnoreRuleMatch {
                    source: source.clone(),
                    line: rule.line,
                    pattern: rule.raw.clone(),
                    negated: rule.pattern.negated,
                    ignored: !rule.pattern.negated,
                    matched_path: full_path.to_vec(),
                });
            }
        }
        None
    }
}

/// Diagnostic ignore-rule evaluator that retains source file, 1-based line
/// numbers, and raw pattern text for `ord file check-ignore`.
#[derive(Debug, Clone, Default)]
pub struct IgnoreTracer {
    ignore_case: bool,
    root: TracedLayer,
    nested: HashMap<Vec<u8>, TracedLayer>,
    info_exclude: TracedLayer,
    excludes_file: TracedLayer,
    max_nested_dir_len: usize,
}

impl IgnoreTracer {
    /// Creates an empty tracer with the given ASCII case-insensitivity setting.
    pub fn with_ignore_case(ignore_case: bool) -> Self {
        Self {
            ignore_case,
            root: TracedLayer::new(IgnoreMatchSource::Gitignore(b".gitignore".to_vec())),
            nested: HashMap::new(),
            info_exclude: TracedLayer::new(IgnoreMatchSource::InfoExclude),
            excludes_file: TracedLayer::default(),
            max_nested_dir_len: 0,
        }
    }

    /// Adds a `.gitignore` file for `dir` (`b""` for root, otherwise `a/b`).
    pub fn add_file(&mut self, dir: &[u8], contents: &[u8]) {
        if dir.is_empty() {
            self.root.extend(contents);
            return;
        }
        let mut source_path = Vec::with_capacity(dir.len().saturating_add(11));
        source_path.extend_from_slice(dir);
        source_path.extend_from_slice(b"/.gitignore");
        let key = FoldedBytes::new(dir, self.ignore_case);
        let layer = self
            .nested
            .entry(key.as_slice().to_vec())
            .or_insert_with(|| TracedLayer::new(IgnoreMatchSource::Gitignore(source_path)));
        layer.extend(contents);
        if !layer.is_empty() && dir.len() > self.max_nested_dir_len {
            self.max_nested_dir_len = dir.len();
        }
    }

    /// Adds one of Git's repository-wide exclude files along with its resolved path.
    pub fn add_exclude_file(&mut self, source: ExcludeSource, path: PathBuf, contents: &[u8]) {
        let layer = match source {
            ExcludeSource::InfoExclude => &mut self.info_exclude,
            ExcludeSource::ExcludesFile => {
                if self.excludes_file.source.is_none() {
                    self.excludes_file.source = Some(IgnoreMatchSource::ExcludesFile(path));
                }
                &mut self.excludes_file
            }
        };
        layer.extend(contents);
    }

    /// Evaluates `path` (`/`-separated, relative to repo root) and returns the
    /// winning rule provenance, if any rule matches `path` or an ignored
    /// ancestor directory.
    pub fn check_path(&self, path: &[u8], is_dir: bool) -> Option<IgnoreRuleMatch> {
        if path.is_empty() {
            return None;
        }
        let mut prev_slash: Option<usize> = None;
        for (i, &b) in path.iter().enumerate() {
            if b == b'/' {
                if let Some(parent) = path.get(..i)
                    && !parent.is_empty()
                    && let Some(m) = self.match_at(parent, prev_slash, true)
                    && m.ignored
                {
                    return Some(m);
                }
                prev_slash = Some(i);
            }
        }
        self.match_at(path, prev_slash, is_dir)
    }

    fn match_at(
        &self,
        path: &[u8],
        last_slash: Option<usize>,
        is_dir: bool,
    ) -> Option<IgnoreRuleMatch> {
        let basename = match last_slash {
            Some(idx) => path.get(idx.saturating_add(1)..).unwrap_or_default(),
            None => path,
        };
        if !self.nested.is_empty()
            && let Some(last) = last_slash
        {
            let scan_end = last.min(self.max_nested_dir_len);
            for i in (1..=scan_end).rev() {
                if path.get(i) == Some(&b'/') {
                    let Some(dir) = path.get(..i) else { continue };
                    let Some(rel) = path.get(i.saturating_add(1)..) else {
                        continue;
                    };
                    if rel.is_empty() {
                        continue;
                    }
                    let dir_key = FoldedBytes::new(dir, self.ignore_case);
                    if let Some(layer) = self.nested.get(dir_key.as_slice()) {
                        let rel_has_slash = i < last;
                        if let Some(m) = layer.match_path(
                            rel,
                            basename,
                            rel_has_slash,
                            is_dir,
                            self.ignore_case,
                            path,
                        ) {
                            return Some(m);
                        }
                    }
                }
            }
        }
        if let Some(m) = self.root.match_path(
            path,
            basename,
            last_slash.is_some(),
            is_dir,
            self.ignore_case,
            path,
        ) {
            return Some(m);
        }
        for layer in [&self.info_exclude, &self.excludes_file] {
            if let Some(m) = layer.match_path(
                path,
                basename,
                last_slash.is_some(),
                is_dir,
                self.ignore_case,
                path,
            ) {
                return Some(m);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests;
