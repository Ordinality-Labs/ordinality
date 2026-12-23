//! The `.gitignore` pattern rules (Requirement 8.5) and Git's own
//! repository-wide exclude files (Requirement 5.1).
//!
//! The pattern format of gitignore(5), matched on bytes. A pattern file
//! applies to the paths below its own directory; deeper files override
//! shallower ones, later patterns override earlier ones, and nothing can be
//! re-included once a parent directory is excluded.
//!
//! A Repository with a Colocated_Git also reads `.git/info/exclude` and the
//! file `core.excludesFile` names (see [`git_excludes`]). gitignore(5) puts
//! both below every `.gitignore`, `core.excludesFile` below `.git/info/exclude`.
//!
//! `shortcut: no POSIX classes such as [:alpha:] inside [...], and a / inside
//! [...] splits the pattern like any other /; add them if a real .gitignore
//! needs them.`

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};

use crate::error::CliError;
use crate::git::{MAX_EXCLUDE_FILE_BYTES, MAX_GIT_CONFIG_BYTES};

/// Inline segment buffer capacity for multi-segment `**` patterns before
/// spilling to a heap `Vec`.
const INLINE_SEGS: usize = 32;

/// One matcher for a single byte of a path segment.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Lit(u8),
    /// `?`
    Any,
    /// `*`
    Star,
    /// `[...]`: the inclusive ranges, and whether the class is negated.
    Class {
        negated: bool,
        ranges: Vec<(u8, u8)>,
    },
}

/// Matcher for one path segment (contains no `/`).
#[derive(Debug, Clone)]
enum SegMatcher {
    /// `*`
    Any,
    /// Plain literal bytes with no wildcards.
    Literal(Box<[u8]>),
    /// `prefix*`
    Prefix(Box<[u8]>),
    /// `*suffix`
    Suffix(Box<[u8]>),
    /// `prefix*suffix`
    PrefixSuffix {
        prefix: Box<[u8]>,
        suffix: Box<[u8]>,
    },
    /// General glob containing `?`, `[...]`, or multiple `*`s.
    Glob(Box<[Tok]>),
}

impl SegMatcher {
    fn from_toks(toks: Vec<Tok>) -> Self {
        if toks.as_slice() == [Tok::Star] {
            return Self::Any;
        }
        let mut star_idx: Option<usize> = None;
        let mut simple = true;
        for (i, tok) in toks.iter().enumerate() {
            match tok {
                Tok::Lit(_) => {}
                Tok::Star if star_idx.is_none() => star_idx = Some(i),
                _ => {
                    simple = false;
                    break;
                }
            }
        }
        if !simple {
            return Self::Glob(toks.into_boxed_slice());
        }
        match star_idx {
            None => Self::Literal(collect_lits(&toks)),
            Some(0) => Self::Suffix(collect_lits(toks.get(1..).unwrap_or_default())),
            Some(i) if i.saturating_add(1) == toks.len() => {
                Self::Prefix(collect_lits(toks.get(..i).unwrap_or_default()))
            }
            Some(i) => Self::PrefixSuffix {
                prefix: collect_lits(toks.get(..i).unwrap_or_default()),
                suffix: collect_lits(toks.get(i.saturating_add(1)..).unwrap_or_default()),
            },
        }
    }

    fn matches(&self, seg: &[u8]) -> bool {
        match self {
            Self::Any => true,
            Self::Literal(lit) => seg == lit.as_ref(),
            Self::Prefix(pre) => seg.starts_with(pre.as_ref()),
            Self::Suffix(suf) => seg.ends_with(suf.as_ref()),
            Self::PrefixSuffix { prefix, suffix } => {
                seg.len() >= prefix.len().saturating_add(suffix.len())
                    && seg.starts_with(prefix.as_ref())
                    && seg.ends_with(suffix.as_ref())
            }
            Self::Glob(toks) => star_match(toks, seg, |t| *t == Tok::Star, tok_matches),
        }
    }
}

fn collect_lits(toks: &[Tok]) -> Box<[u8]> {
    toks.iter()
        .filter_map(|t| match t {
            Tok::Lit(b) => Some(*b),
            _ => None,
        })
        .collect::<Vec<u8>>()
        .into_boxed_slice()
}

/// One matcher for a segment of a path inside a `**` pattern.
#[derive(Debug, Clone)]
enum Seg {
    /// `**` as a whole segment: zero or more segments.
    AnyDepth,
    Matcher(SegMatcher),
}

/// Specialized shape of a parsed `.gitignore` pattern.
#[derive(Debug, Clone)]
enum PatternKind {
    /// Unanchored single segment (or `**/seg`): matches only the final
    /// segment (basename) of the relative path.
    Basename(SegMatcher),
    /// Anchored single segment (e.g. `/build`): matches only a single-segment
    /// relative path directly under the `.gitignore`'s directory.
    RootSingle(SegMatcher),
    /// Anchored multi-segment pattern with no `**` (e.g. `src/gen/*.rs`).
    Fixed(Vec<SegMatcher>),
    /// Multi-segment pattern containing `**` (e.g. `a/**/b`, `out/**`).
    General(Vec<Seg>),
}

/// One line of a `.gitignore`, parsed.
#[derive(Debug, Clone)]
struct Pattern {
    kind: PatternKind,
    negated: bool,
    dir_only: bool,
    /// 1-based line number in the source ignore file.
    line: usize,
    /// Raw pattern text from the source ignore file (with BOM, `\r`, and
    /// unescaped trailing spaces stripped).
    raw: Box<[u8]>,
}

/// Lazily split path segments for `PatternKind::General`, using a stack array
/// for normal depths so common paths allocate nothing.
struct SegsBuf<'a> {
    inline: [&'a [u8]; INLINE_SEGS],
    len: usize,
    heap: Vec<&'a [u8]>,
    initialized: bool,
}

impl<'a> SegsBuf<'a> {
    fn new() -> Self {
        Self {
            inline: [b"".as_slice(); INLINE_SEGS],
            len: 0,
            heap: Vec::new(),
            initialized: false,
        }
    }

    fn get_or_init(&mut self, rel: &'a [u8]) -> &[&'a [u8]] {
        if !self.initialized {
            self.initialized = true;
            let mut iter = rel.split(|&b| b == b'/');
            while let Some(part) = iter.next() {
                if let Some(slot) = self.inline.get_mut(self.len) {
                    *slot = part;
                    self.len = self.len.saturating_add(1);
                } else {
                    let mut vec = Vec::with_capacity(INLINE_SEGS.saturating_add(8));
                    vec.extend_from_slice(&self.inline);
                    vec.push(part);
                    vec.extend(iter);
                    self.heap = vec;
                    break;
                }
            }
        }
        if !self.heap.is_empty() {
            self.heap.as_slice()
        } else {
            self.inline.get(..self.len).unwrap_or_default()
        }
    }
}

/// Which of Git's repository-wide exclude files a pattern came from.
///
/// gitignore(5) orders them below every `.gitignore`, `.git/info/exclude`
/// below `core.excludesFile` (Requirement 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExcludeSource {
    /// The Repository's `.git/info/exclude`.
    InfoExclude,
    /// The file `core.excludesFile` names, by default
    /// `$XDG_CONFIG_HOME/git/ignore` or `~/.config/git/ignore`.
    ExcludesFile,
}

/// Where an ignore rule came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IgnoreSource {
    /// Root `.gitignore` or nested `<dir>/.gitignore` (repository-relative).
    Gitignore {
        /// Repository-relative directory containing `.gitignore` (`b""` for root).
        dir: Vec<u8>,
    },
    /// `.git/info/exclude` in a colocated Git repository.
    InfoExclude,
    /// The file configured by `core.excludesFile` (or Git's default global ignore).
    ExcludesFile {
        /// Path to the excludes file, if recorded.
        path: Option<PathBuf>,
    },
}

impl IgnoreSource {
    /// Display path for this ignore source, matching Git's `check-ignore -v`
    /// conventions (repository-relative for `.gitignore` and `.git/info/exclude`,
    /// configured path for `core.excludesFile`).
    pub fn display_path(&self) -> Vec<u8> {
        match self {
            Self::Gitignore { dir } => {
                if dir.is_empty() {
                    b".gitignore".to_vec()
                } else {
                    let mut out = Vec::with_capacity(dir.len().saturating_add(11));
                    out.extend_from_slice(dir);
                    out.extend_from_slice(b"/.gitignore");
                    out
                }
            }
            Self::InfoExclude => b".git/info/exclude".to_vec(),
            Self::ExcludesFile { path: Some(path) } => path.as_os_str().as_encoded_bytes().to_vec(),
            Self::ExcludesFile { path: None } => b"core.excludesFile".to_vec(),
        }
    }
}

/// Provenance of the ignore rule that determined the status of a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoreMatch {
    /// Which ignore file contained the matching rule.
    pub source: IgnoreSource,
    /// 1-based line number in the ignore file.
    pub line: usize,
    /// Raw pattern text from the ignore file.
    pub pattern: Vec<u8>,
    /// Whether the matching rule is a negation (`!pattern`).
    pub negated: bool,
    /// When the path is ignored because an ancestor directory is ignored,
    /// the repository-relative path of that ancestor directory; `None` when
    /// the rule matched the target path itself.
    pub matched_ancestor: Option<Vec<u8>>,
}

impl IgnoreMatch {
    /// Whether this match results in the path being ignored.
    pub fn is_ignored(&self) -> bool {
        !self.negated
    }
}

/// The `.gitignore` files read so far: root rules plus any nested directory
/// rules keyed by their repository-relative directory path (`/ `-separated,
/// empty for the root), and Git's repository-wide files from
/// [`IgnoreRules::add_exclude_file`].
#[derive(Debug, Clone, Default)]
pub struct IgnoreRules {
    root: Vec<Pattern>,
    nested: HashMap<Vec<u8>, Vec<Pattern>>,
    /// `.git/info/exclude` (Requirement 5.1), below every `.gitignore`.
    info_exclude: Vec<Pattern>,
    /// `core.excludesFile` (Requirement 5.1), below `.git/info/exclude`.
    excludes_file: Vec<Pattern>,
    /// Path to the configured `core.excludesFile`, when loaded with provenance.
    excludes_file_path: Option<PathBuf>,
    /// Longest directory key in `nested`, used to skip hash lookups for deeper
    /// ancestor prefixes that cannot exist in `nested`.
    max_nested_dir_len: usize,
}

impl IgnoreRules {
    /// No rules: nothing is ignored.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether no patterns have been loaded.
    pub fn is_empty(&self) -> bool {
        self.root.is_empty()
            && self.nested.is_empty()
            && self.info_exclude.is_empty()
            && self.excludes_file.is_empty()
    }

    /// Adds the contents of one of Git's repository-wide exclude files
    /// (Requirement 5.1). Its patterns are anchored at the root and apply
    /// below every `.gitignore`; `core.excludesFile` applies below
    /// `.git/info/exclude`, as gitignore(5) orders them.
    pub fn add_exclude_file(&mut self, source: ExcludeSource, contents: &[u8]) {
        let list = match source {
            ExcludeSource::InfoExclude => &mut self.info_exclude,
            ExcludeSource::ExcludesFile => &mut self.excludes_file,
        };
        list.extend(file_patterns(contents));
    }

    /// Like [`Self::add_exclude_file`], also recording the filesystem path of
    /// `core.excludesFile` for provenance reporting.
    pub fn add_exclude_file_with_path(
        &mut self,
        source: ExcludeSource,
        path: Option<PathBuf>,
        contents: &[u8],
    ) {
        if source == ExcludeSource::ExcludesFile {
            self.excludes_file_path = path;
        }
        self.add_exclude_file(source, contents);
    }

    /// Adds the contents of the `.gitignore` in `dir` (`b""` for the root,
    /// otherwise `a/b` with no leading or trailing `/`). A second file for
    /// the same directory is read after the first.
    pub fn add_file(&mut self, dir: &[u8], contents: &[u8]) {
        let patterns = file_patterns(contents);
        if dir.is_empty() {
            self.root.extend(patterns);
            return;
        }
        let mut parsed = patterns.peekable();
        if parsed.peek().is_none() {
            return;
        }
        if dir.len() > self.max_nested_dir_len {
            self.max_nested_dir_len = dir.len();
        }
        if let Some(list) = self.nested.get_mut(dir) {
            list.extend(parsed);
        } else {
            self.nested.insert(dir.to_vec(), parsed.collect());
        }
    }

    /// Whether the rules ignore `path` (relative to the root, `/`-separated,
    /// no leading or trailing `/`); `is_dir` says whether it is a directory.
    /// A path below an ignored directory is ignored.
    pub fn is_ignored(&self, path: &[u8], is_dir: bool) -> bool {
        if path.is_empty() || self.is_empty() {
            return false;
        }
        let mut prev_slash: Option<usize> = None;
        for (i, &b) in path.iter().enumerate() {
            if b == b'/' {
                if let Some(parent) = path.get(..i) {
                    if !parent.is_empty() && self.verdict_at(parent, prev_slash, true) {
                        return true;
                    }
                }
                prev_slash = Some(i);
            }
        }
        self.verdict_at(path, prev_slash, is_dir)
    }

    /// Whether the rules ignore `path` directly, assuming no ancestor
    /// directory of `path` is ignored.
    ///
    /// Use this during a top-down directory walk that skips ignored
    /// directories instead of descending into them: it avoids re-checking
    /// every ancestor directory on each entry.
    pub fn is_ignored_entry(&self, path: &[u8], is_dir: bool) -> bool {
        if path.is_empty() || self.is_empty() {
            return false;
        }
        let last_slash = path.iter().rposition(|&b| b == b'/');
        self.verdict_at(path, last_slash, is_dir)
    }

    /// The last matching pattern's answer for exactly `path`, deepest file
    /// first; `false` when none matches.
    fn verdict_at(&self, path: &[u8], last_slash: Option<usize>, is_dir: bool) -> bool {
        let basename = match last_slash {
            Some(idx) => path.get(idx.saturating_add(1)..).unwrap_or_default(),
            None => path,
        };
        if !self.nested.is_empty() {
            if let Some(last) = last_slash {
                // Walk ancestor directories deepest-first by scanning `/` from
                // the right, stopping hash lookups once `i` exceeds the
                // longest nested `.gitignore` directory path.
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
                        if let Some(list) = self.nested.get(dir) {
                            let rel_has_slash = i < last;
                            if let Some(answer) =
                                verdict_in_list(list, rel, basename, rel_has_slash, is_dir)
                            {
                                return answer;
                            }
                        }
                    }
                }
            }
        }
        if !self.root.is_empty() {
            if let Some(answer) =
                verdict_in_list(&self.root, path, basename, last_slash.is_some(), is_dir)
            {
                return answer;
            }
        }
        // Git's own files come last: either can hold a negation that a
        // `.gitignore` overrides, but not the other way round.
        for list in [self.info_exclude.as_slice(), self.excludes_file.as_slice()] {
            if let Some(answer) =
                verdict_in_list(list, path, basename, last_slash.is_some(), is_dir)
            {
                return answer;
            }
        }
        false
    }

    /// Returns provenance for the rule that determines whether `path` is
    /// ignored, or `None` when no rule matches `path` or any ancestor directory.
    ///
    /// If an ancestor directory is ignored (non-negated), returns that rule
    /// with `matched_ancestor: Some(ancestor)` because nothing below an ignored
    /// directory can be re-included. If a negation rule matches `path` itself
    /// (and no ancestor is ignored), returns `Some(IgnoreMatch)` with
    /// `negated: true` (so `is_ignored()` is `false`).
    pub fn check_ignore(&self, path: &[u8], is_dir: bool) -> Option<IgnoreMatch> {
        if path.is_empty() || self.is_empty() {
            return None;
        }
        let mut prev_slash: Option<usize> = None;
        for (i, &b) in path.iter().enumerate() {
            if b == b'/' {
                if let Some(parent) = path.get(..i) {
                    if !parent.is_empty() {
                        if let Some(mut m) = self.match_at(parent, prev_slash, true) {
                            if !m.negated {
                                m.matched_ancestor = Some(parent.to_vec());
                                return Some(m);
                            }
                        }
                    }
                }
                prev_slash = Some(i);
            }
        }
        self.match_at(path, prev_slash, is_dir)
    }

    /// The last matching pattern's provenance for exactly `path`, deepest file
    /// first; `None` when no rule matches.
    fn match_at(
        &self,
        path: &[u8],
        last_slash: Option<usize>,
        is_dir: bool,
    ) -> Option<IgnoreMatch> {
        let basename = match last_slash {
            Some(idx) => path.get(idx.saturating_add(1)..).unwrap_or_default(),
            None => path,
        };
        if !self.nested.is_empty() {
            if let Some(last) = last_slash {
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
                        if let Some(list) = self.nested.get(dir) {
                            let rel_has_slash = i < last;
                            if let Some(p) =
                                match_in_list(list, rel, basename, rel_has_slash, is_dir)
                            {
                                return Some(IgnoreMatch {
                                    source: IgnoreSource::Gitignore { dir: dir.to_vec() },
                                    line: p.line,
                                    pattern: p.raw.to_vec(),
                                    negated: p.negated,
                                    matched_ancestor: None,
                                });
                            }
                        }
                    }
                }
            }
        }
        if !self.root.is_empty() {
            if let Some(p) = match_in_list(&self.root, path, basename, last_slash.is_some(), is_dir)
            {
                return Some(IgnoreMatch {
                    source: IgnoreSource::Gitignore { dir: Vec::new() },
                    line: p.line,
                    pattern: p.raw.to_vec(),
                    negated: p.negated,
                    matched_ancestor: None,
                });
            }
        }
        if !self.info_exclude.is_empty() {
            if let Some(p) = match_in_list(
                &self.info_exclude,
                path,
                basename,
                last_slash.is_some(),
                is_dir,
            ) {
                return Some(IgnoreMatch {
                    source: IgnoreSource::InfoExclude,
                    line: p.line,
                    pattern: p.raw.to_vec(),
                    negated: p.negated,
                    matched_ancestor: None,
                });
            }
        }
        if !self.excludes_file.is_empty() {
            if let Some(p) = match_in_list(
                &self.excludes_file,
                path,
                basename,
                last_slash.is_some(),
                is_dir,
            ) {
                return Some(IgnoreMatch {
                    source: IgnoreSource::ExcludesFile {
                        path: self.excludes_file_path.clone(),
                    },
                    line: p.line,
                    pattern: p.raw.to_vec(),
                    negated: p.negated,
                    matched_ancestor: None,
                });
            }
        }
        None
    }
}

/// Loads all ignore rules that can apply to `paths` in a repository rooted at
/// `repo_root` with `.ord` directory `ord_dir`, matching `wc/scan.rs`
/// precedence and symlink/case-insensitivity rules without spawning Git.
pub fn load_for_paths(
    repo_root: &Path,
    ord_dir: &Path,
    paths: &[Vec<u8>],
) -> Result<IgnoreRules, CliError> {
    let mut rules = IgnoreRules::new();
    if let Some(files) = git_excludes(repo_root, ord_dir) {
        for (source, path) in &files {
            let read = match source {
                ExcludeSource::InfoExclude => read_bounded(path, MAX_EXCLUDE_FILE_BYTES),
                ExcludeSource::ExcludesFile => {
                    read_bounded_following_symlinks(path, MAX_EXCLUDE_FILE_BYTES)
                }
            };
            match read {
                Ok(BoundedFile::Bytes(contents)) => {
                    rules.add_exclude_file_with_path(*source, Some(path.clone()), &contents);
                }
                Ok(BoundedFile::NotFound) => {}
                Ok(BoundedFile::NotRegular) => {
                    return Err(CliError::Io {
                        path: path.clone(),
                        source: io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "expected a regular file",
                        ),
                    });
                }
                Ok(BoundedFile::TooLarge) => {
                    return Err(CliError::Io {
                        path: path.clone(),
                        source: io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("exceeds maximum size of {MAX_EXCLUDE_FILE_BYTES} bytes"),
                        ),
                    });
                }
                Err(source) => {
                    return Err(CliError::Io {
                        path: path.clone(),
                        source,
                    });
                }
            }
        }
    }

    // Collect all unique ancestor directories (plus root `""`), ordered
    // shallowest-first so ignored directories are detected before descending.
    let mut dirs: BTreeSet<(usize, Vec<u8>)> = BTreeSet::new();
    dirs.insert((0, Vec::new()));
    for path in paths {
        let mut depth = 0usize;
        for (i, &b) in path.iter().enumerate() {
            if b == b'/' {
                if let Some(parent) = path.get(..i) {
                    if !parent.is_empty() {
                        depth = depth.saturating_add(1);
                        dirs.insert((depth, parent.to_vec()));
                    }
                }
            }
        }
    }

    for (_depth, dir) in dirs {
        if !dir.is_empty() && rules.is_ignored(&dir, true) {
            continue;
        }
        let Some(abs_dir) = resolve_real_dir(repo_root, &dir)? else {
            continue;
        };
        let gitignore = abs_dir.join(".gitignore");
        match fs::symlink_metadata(&gitignore).and_then(|m| {
            if m.file_type().is_file() {
                fs::read(&gitignore).map(Some)
            } else {
                Ok(None)
            }
        }) {
            Ok(Some(contents)) => rules.add_file(&dir, &contents),
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(CliError::Io {
                    path: gitignore,
                    source,
                });
            }
        }
    }
    Ok(rules)
}

/// Resolves `dir` (repository-relative `/`-separated bytes) below `repo_root`,
/// verifying with `symlink_metadata` that every component is a real directory
/// (never traversing symlinks). Returns `Ok(None)` when any component is
/// missing or is not a directory.
fn resolve_real_dir(repo_root: &Path, dir: &[u8]) -> Result<Option<PathBuf>, CliError> {
    let mut cur = repo_root.to_path_buf();
    if dir.is_empty() {
        return Ok(Some(cur));
    }
    for comp in dir.split(|&b| b == b'/') {
        if comp.is_empty() {
            continue;
        }
        let Some(os_comp) = bytes_to_os_str(comp) else {
            return Ok(None);
        };
        cur.push(os_comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => return Ok(None),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(source) => {
                return Err(CliError::Io { path: cur, source });
            }
        }
    }
    Ok(Some(cur))
}

#[cfg(unix)]
fn bytes_to_os_str(bytes: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn bytes_to_os_str(bytes: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(bytes).ok().map(OsStr::new)
}

/// The patterns in the bytes of a file in gitignore format, whether a
/// `.gitignore` or one of Git's exclude files: a leading UTF-8 BOM and CRLF
/// line endings are handled, and blank lines and comments skipped.
fn file_patterns(contents: &[u8]) -> impl Iterator<Item = Pattern> + '_ {
    let contents = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(contents);
    contents
        .split(|&b| b == b'\n')
        .enumerate()
        .filter_map(|(idx, line)| {
            let line_no = idx.saturating_add(1);
            parse_line(line.strip_suffix(b"\r").unwrap_or(line), line_no)
        })
}

/// The exclude files Git contributes to the Repository at `root`, lowest
/// precedence first, or `None` when `root` has no Colocated_Git.
///
/// A Repository is colocated when `<root>/.git` is a directory and colocation
/// wrote `<sor_dir>/git/config` (Requirement 4.4). Until it did, no Repository
/// is colocated and a Snapshot reads no Git file at all.
pub fn git_excludes(root: &Path, sor_dir: &Path) -> Option<Vec<(ExcludeSource, PathBuf)>> {
    if !crate::git::colocate::is_real_dir(&root.join(".git"))
        || !crate::git::colocate::is_real_file(&sor_dir.join("git").join("config"))
    {
        return None;
    }
    let mut files = Vec::with_capacity(2);
    if let Some(path) = user_excludes_file(root) {
        files.push((ExcludeSource::ExcludesFile, path));
    }
    files.push((
        ExcludeSource::InfoExclude,
        root.join(".git").join("info").join("exclude"),
    ));
    Some(files)
}

/// What Git's configuration says about `core.excludesFile`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ExcludesSetting {
    /// An empty value: Git reads no exclude file.
    Off,
    /// The file the value names.
    File(PathBuf),
}

/// The file `core.excludesFile` names: the value Git's configuration files
/// set, or Git's default when none does.
fn user_excludes_file(root: &Path) -> Option<PathBuf> {
    match configured_excludes_file(root) {
        Some(ExcludesSetting::File(path)) => Some(path),
        Some(ExcludesSetting::Off) => None,
        None => default_excludes_file(),
    }
}

/// `shortcut: core.excludesFile is parsed from the Git configuration files
/// here rather than through git/config.rs, which needs a Git and so may start
/// a process, and a Snapshot that changes nothing must start none. The cost is
/// that only this key is read and that include.path and includeIf are not
/// followed, so a value set in an included file is missed; and a value that
/// `git -c` or GIT_CONFIG_* options would override is not seen.`
///
/// The last `core.excludesFile` set, later files winning as Git orders them.
fn configured_excludes_file(root: &Path) -> Option<ExcludesSetting> {
    let mut value = None;
    let files = config_files(root);
    for (file, follow_symlinks) in &files {
        let read = if *follow_symlinks {
            read_bounded_following_symlinks(file, MAX_GIT_CONFIG_BYTES)
        } else {
            read_bounded(file, MAX_GIT_CONFIG_BYTES)
        };
        let Ok(BoundedFile::Bytes(contents)) = read else {
            continue;
        };
        if let Some(setting) = excludes_value(&contents) {
            value = Some(setting);
        }
    }
    value
}

/// Git's configuration files in the order it reads them, so that a value in a
/// later file overrides an earlier one. A file that is missing, as most of
/// them are, contributes nothing.
///
/// The boolean indicates whether symlinks are followed: system and user-level
/// global config files may be symlinks (for example, managed dotfiles), while
/// the repository-local `.git/config` is untrusted and must not follow symlinks.
fn config_files(root: &Path) -> Vec<(PathBuf, bool)> {
    let mut files = Vec::new();
    // Ignore `GIT_CONFIG_SYSTEM` and `GIT_CONFIG_GLOBAL` to match
    // `REMOVED_ENVIRONMENT` in `git/binary.rs`.
    if crate::env::var_os("GIT_CONFIG_NOSYSTEM").is_none() {
        files.extend(system_config_file().map(|path| (path, true)));
    }
    if let Some(dir) = xdg_config_dir() {
        files.push((dir.join("git").join("config"), true));
    }
    if let Some(home) = home_dir() {
        files.push((home.join(".gitconfig"), true));
    }
    let dot_git = root.join(".git");
    if crate::git::colocate::is_real_dir(&dot_git) {
        files.push((dot_git.join("config"), false));
    }
    files
}

/// Git's system-wide configuration file.
#[cfg(windows)]
fn system_config_file() -> Option<PathBuf> {
    crate::env::var_os("PROGRAMDATA")
        .filter(|v| !v.is_empty())
        .map(|dir| PathBuf::from(dir).join("Git").join("config"))
}

/// Git's system-wide configuration file.
#[cfg(not(windows))]
fn system_config_file() -> Option<PathBuf> {
    Some(PathBuf::from("/etc/gitconfig"))
}

/// `$XDG_CONFIG_HOME`, when set to a non-empty value.
fn xdg_config_home() -> Option<PathBuf> {
    crate::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// `$XDG_CONFIG_HOME`, or `~/.config` when it is not set, as Git falls back.
fn xdg_config_dir() -> Option<PathBuf> {
    xdg_config_home().or_else(|| home_dir().map(|home| home.join(".config")))
}

/// The user's home directory as Git finds it: `HOME`, else `USERPROFILE`.
fn home_dir() -> Option<PathBuf> {
    crate::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| crate::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

/// Git's default exclude file: `$XDG_CONFIG_HOME/git/ignore`, else
/// `~/.config/git/ignore`.
fn default_excludes_file() -> Option<PathBuf> {
    xdg_config_dir().map(|dir| dir.join("git").join("ignore"))
}

/// The `core.excludesFile` value in one Git configuration file, if it sets it.
fn excludes_value(contents: &[u8]) -> Option<ExcludesSetting> {
    let text = String::from_utf8_lossy(contents);
    let mut section = String::new();
    let mut found = None;
    for line in logical_lines(&text) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            // Only a plain `[core]` holds this key: `[core "sub"]` holds
            // `core.sub.*` ones instead.
            let name = rest.split(']').next().unwrap_or_default().trim();
            section = if name.is_empty() || name.contains(char::is_whitespace) {
                String::new()
            } else {
                name.to_ascii_lowercase()
            };
            continue;
        }
        if section != "core" {
            continue;
        }
        let (key, value) = split_key_value(line);
        if !key.eq_ignore_ascii_case("excludesFile") {
            continue;
        }
        let value = unquote(strip_comment(value.unwrap_or_default()).trim());
        found = Some(if value.is_empty() {
            ExcludesSetting::Off
        } else {
            ExcludesSetting::File(expand_tilde(&value))
        });
    }
    found
}

/// The file's lines, a line ending in `\` joined to the next one.
fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut joined = String::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        match line.strip_suffix('\\') {
            Some(head) => joined.push_str(head),
            None => {
                joined.push_str(line);
                lines.push(std::mem::take(&mut joined));
            }
        }
    }
    if !joined.is_empty() {
        lines.push(joined);
    }
    lines
}

/// Splits one configuration line at its `=`, or else at its first run of
/// whitespace, into the key and the value after it.
fn split_key_value(line: &str) -> (&str, Option<&str>) {
    if let Some(i) = line.find('=') {
        let key = line.get(..i).unwrap_or_default().trim_end();
        let value = line.get(i.saturating_add(1)..).unwrap_or_default();
        return (key, Some(value));
    }
    match line.split_once(char::is_whitespace) {
        Some((key, value)) => (key, Some(value)),
        None => (line, None),
    }
}

/// Drops a trailing comment: a `#` or `;` that starts the value or follows
/// whitespace, outside double quotes.
fn strip_comment(value: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    let mut after_space = true;
    for (i, c) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted && after_space && (c == '#' || c == ';') {
            return value.get(..i).unwrap_or(value);
        }
        after_space = c.is_whitespace();
    }
    value
}

/// Removes Git's double quotes and backslash escapes from a config value.
fn unquote(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut escaped = false;
    for c in value.chars() {
        if escaped {
            out.push(match c {
                'n' => '\n',
                't' => '\t',
                'b' => '\u{8}',
                other => other,
            });
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            // Git strips unescaped double quotes anywhere in a value.
        } else {
            out.push(c);
        }
    }
    out
}

/// An absolute path for a configured one, with a leading `~` made the user's
/// home directory.
fn expand_tilde(value: &str) -> PathBuf {
    if value == "~" {
        return home_dir().unwrap_or_else(|| PathBuf::from(value));
    }
    let rest = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"));
    match rest {
        Some(rest) => home_dir().map_or_else(|| PathBuf::from(value), |home| home.join(rest)),
        None => PathBuf::from(value),
    }
}

fn verdict_in_list(
    list: &[Pattern],
    rel: &[u8],
    basename: &[u8],
    has_slash: bool,
    is_dir: bool,
) -> Option<bool> {
    let mut segs_buf: Option<SegsBuf<'_>> = None;
    for p in list.iter().rev() {
        if !is_dir && p.dir_only {
            continue;
        }
        if p.matches(rel, basename, has_slash, &mut segs_buf) {
            return Some(!p.negated);
        }
    }
    None
}

fn match_in_list<'a>(
    list: &'a [Pattern],
    rel: &[u8],
    basename: &[u8],
    has_slash: bool,
    is_dir: bool,
) -> Option<&'a Pattern> {
    let mut segs_buf: Option<SegsBuf<'_>> = None;
    for p in list.iter().rev() {
        if !is_dir && p.dir_only {
            continue;
        }
        if p.matches(rel, basename, has_slash, &mut segs_buf) {
            return Some(p);
        }
    }
    None
}

impl Pattern {
    fn matches<'a>(
        &self,
        rel: &'a [u8],
        basename: &[u8],
        has_slash: bool,
        segs_buf: &mut Option<SegsBuf<'a>>,
    ) -> bool {
        match &self.kind {
            PatternKind::Basename(m) => m.matches(basename),
            PatternKind::RootSingle(m) => !has_slash && m.matches(rel),
            PatternKind::Fixed(matchers) => {
                if !has_slash {
                    return false;
                }
                let mut parts = rel.split(|&b| b == b'/');
                for m in matchers {
                    let Some(part) = parts.next() else {
                        return false;
                    };
                    if !m.matches(part) {
                        return false;
                    }
                }
                parts.next().is_none()
            }
            PatternKind::General(segs) => {
                if let Some(Seg::Matcher(first_m)) = segs.first() {
                    let first_seg = if has_slash {
                        rel.split(|&b| b == b'/').next().unwrap_or(rel)
                    } else {
                        rel
                    };
                    if !first_m.matches(first_seg) {
                        return false;
                    }
                }
                if let Some(Seg::Matcher(last_m)) = segs.last() {
                    if !last_m.matches(basename) {
                        return false;
                    }
                }
                let path_segs = segs_buf.get_or_insert_with(SegsBuf::new).get_or_init(rel);
                star_match(
                    segs,
                    path_segs,
                    |s| matches!(s, Seg::AnyDepth),
                    |s, seg| match s {
                        Seg::AnyDepth => false,
                        Seg::Matcher(m) => m.matches(seg),
                    },
                )
            }
        }
    }
}

fn tok_matches(tok: &Tok, byte: &u8) -> bool {
    match tok {
        Tok::Lit(l) => l == byte,
        Tok::Any => true,
        Tok::Star => false,
        Tok::Class { negated, ranges } => {
            ranges.iter().any(|&(lo, hi)| lo <= *byte && *byte <= hi) != *negated
        }
    }
}

/// Matches all of `text` against `pat`, where a pattern item for which
/// `is_star` holds matches any number of text items (including none) and
/// every other item matches exactly one text item for which `eq` holds.
/// Remembers only the last star, so it runs in O(pattern x text) even on
/// hostile patterns.
fn star_match<P, T>(
    pat: &[P],
    text: &[T],
    is_star: impl Fn(&P) -> bool,
    eq: impl Fn(&P, &T) -> bool,
) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    // Pattern and text positions to resume from when the next item fails.
    let mut resume: Option<(usize, usize)> = None;
    loop {
        if t >= text.len() {
            while pat.get(p).is_some_and(&is_star) {
                p = p.saturating_add(1);
            }
            return p >= pat.len();
        }
        match (pat.get(p), text.get(t)) {
            (Some(item), _) if is_star(item) => {
                p = p.saturating_add(1);
                resume = Some((p, t));
            }
            (Some(item), Some(unit)) if eq(item, unit) => {
                p = p.saturating_add(1);
                t = t.saturating_add(1);
            }
            _ => match resume {
                Some((rp, rt)) => {
                    let next = rt.saturating_add(1);
                    resume = Some((rp, next));
                    p = rp;
                    t = next;
                }
                None => return false,
            },
        }
    }
}

/// Parses one line (no line ending) into a pattern; `None` for a blank line,
/// a comment, and a pattern that can never match (an unclosed `[` or a
/// trailing `\`).
fn parse_line(line: &[u8], line_no: usize) -> Option<Pattern> {
    let line = trim_trailing_spaces(line);
    if line.first().is_none_or(|&b| b == b'#') {
        return None;
    }
    let raw = line.to_vec().into_boxed_slice();
    let (negated, body) = match line.strip_prefix(b"!") {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let (dir_only, body) = match body.strip_suffix(b"/") {
        Some(rest) => (true, rest),
        None => (false, body),
    };
    let anchored = body.contains(&b'/');
    let body = body.strip_prefix(b"/").unwrap_or(body);
    if body.is_empty() {
        return None;
    }
    let mut segs = Vec::new();
    if !anchored {
        segs.push(Seg::AnyDepth);
    }
    for part in body.split(|&b| b == b'/') {
        let seg = if part == b"**" {
            if matches!(segs.last(), Some(Seg::AnyDepth)) {
                continue;
            }
            Seg::AnyDepth
        } else {
            Seg::Matcher(SegMatcher::from_toks(parse_glob(part)?))
        };
        segs.push(seg);
    }
    // A trailing `**` matches what is inside, not the directory itself: at
    // least one segment, then any number more.
    if matches!(segs.last(), Some(Seg::AnyDepth)) {
        segs.pop();
        segs.push(Seg::Matcher(SegMatcher::Any));
        segs.push(Seg::AnyDepth);
    }
    let kind = classify_segs(segs);
    Some(Pattern {
        kind,
        negated,
        dir_only,
        line: line_no,
        raw,
    })
}

fn classify_segs(mut segs: Vec<Seg>) -> PatternKind {
    if segs.len() == 2 && matches!(segs.first(), Some(Seg::AnyDepth)) {
        if let Some(Seg::Matcher(m)) = segs.pop() {
            return PatternKind::Basename(m);
        }
    }
    if segs.len() == 1 {
        if let Some(Seg::Matcher(m)) = segs.pop() {
            return PatternKind::RootSingle(m);
        }
    }
    if !segs.iter().any(|s| matches!(s, Seg::AnyDepth)) {
        let matchers = segs
            .into_iter()
            .filter_map(|s| match s {
                Seg::Matcher(m) => Some(m),
                Seg::AnyDepth => None,
            })
            .collect();
        return PatternKind::Fixed(matchers);
    }
    PatternKind::General(segs)
}

/// Drops trailing spaces unless a `\` escapes them.
fn trim_trailing_spaces(line: &[u8]) -> &[u8] {
    let mut first_trailing_space: Option<usize> = None;
    let mut i = 0usize;
    while let Some(&b) = line.get(i) {
        match b {
            b' ' => {
                first_trailing_space.get_or_insert(i);
            }
            b'\\' => {
                i = i.saturating_add(1);
                if i >= line.len() {
                    return line;
                }
                first_trailing_space = None;
            }
            _ => first_trailing_space = None,
        }
        i = i.saturating_add(1);
    }
    first_trailing_space
        .and_then(|n| line.get(..n))
        .unwrap_or(line)
}

/// Parses the bytes of one path segment into byte matchers.
fn parse_glob(segment: &[u8]) -> Option<Vec<Tok>> {
    let mut toks = Vec::new();
    let mut rest = segment;
    while let Some((&c, tail)) = rest.split_first() {
        rest = tail;
        match c {
            b'*' => {
                if toks.last() != Some(&Tok::Star) {
                    toks.push(Tok::Star);
                }
            }
            b'?' => toks.push(Tok::Any),
            b'[' => {
                let (class, after) = parse_class(rest)?;
                toks.push(class);
                rest = after;
            }
            b'\\' => {
                let (&escaped, after) = rest.split_first()?;
                toks.push(Tok::Lit(escaped));
                rest = after;
            }
            _ => toks.push(Tok::Lit(c)),
        }
    }
    Some(toks)
}

/// Parses a `[...]` class whose `[` is already consumed. A `]` first in the
/// class is a member; `a-z` is a range; `\` escapes. Returns the class and
/// the bytes after its `]`, or `None` when it is never closed.
fn parse_class(mut rest: &[u8]) -> Option<(Tok, &[u8])> {
    let mut negated = false;
    if let Some((b'!' | b'^', tail)) = rest.split_first() {
        negated = true;
        rest = tail;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let (&c, tail) = rest.split_first()?;
        rest = tail;
        if c == b']' && !first {
            return Some((Tok::Class { negated, ranges }, rest));
        }
        first = false;
        let lo = if c == b'\\' {
            let (&escaped, tail) = rest.split_first()?;
            rest = tail;
            escaped
        } else {
            c
        };
        let mut hi = lo;
        if let Some((b'-', after_dash)) = rest.split_first() {
            if let Some((&h, tail)) = after_dash.split_first() {
                if h == b'\\' {
                    let (&escaped, tail) = tail.split_first()?;
                    hi = escaped;
                    rest = tail;
                } else if h != b']' {
                    hi = h;
                    rest = tail;
                }
            }
        }
        ranges.push((lo, hi));
    }
}

#[cfg(test)]
#[path = "ignore_tests.rs"]
mod tests;
