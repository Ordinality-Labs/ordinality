//! In-process unified diff engine for `ord diff`, `ord show`, `ord log -p`,
//! and `ord undo --run --patch`.

pub mod myers;
pub mod render;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal};

use clap::ValueEnum;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitLink;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use crate::display::escape;
use crate::error::CliError;
use crate::wc::state::Entry;

use self::myers::{diff_lines, split_lines, EditOp};

/// Number of initial bytes scanned for NUL bytes during binary detection.
const BINARY_SNIFF_LEN: usize = 8192;

/// Controls whether ANSI color escape codes are emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ColorChoice {
    /// Emit color only when stdout is a terminal and `NO_COLOR` is unset.
    #[default]
    Auto,
    /// Always emit ANSI color escape codes.
    Always,
    /// Never emit ANSI color escape codes.
    Never,
}

impl ColorChoice {
    /// Resolves whether color should be emitted for the current environment.
    pub fn should_color(self) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => io::stdout().is_terminal() && crate::env::var_os("NO_COLOR").is_none(),
        }
    }
}

/// Output format for a diff rendering pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffFormat {
    /// Standard unified diff with `@@` hunks.
    #[default]
    Unified,
    /// Per-file insertion/deletion histogram and totals (`--stat`).
    Stat,
    /// One-letter status code and path per changed entry (`--name-status`).
    NameStatus,
}

/// Rendering options shared by diff commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffOptions {
    /// Output format.
    pub format: DiffFormat,
    /// Context lines around each hunk (default 3).
    pub context: usize,
    /// Whether to emit ANSI color escape codes.
    pub color: bool,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            format: DiffFormat::Unified,
            context: 3,
            color: false,
        }
    }
}

/// High-level classification of how a path changed between two trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileChangeKind {
    /// Entry exists only in the new tree.
    Added,
    /// Entry exists only in the old tree.
    Deleted,
    /// Entry content changed with the same kind.
    Modified,
    /// Entry flipped between regular and executable file with identical content.
    ModeChanged,
    /// Entry changed between distinct kinds (for example file to symlink).
    KindChanged,
    /// Entry is a conflict marker.
    Conflict,
}

/// Line or byte counts used by `--stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiffStats {
    /// Inserted text lines.
    pub insertions: usize,
    /// Deleted text lines.
    pub deletions: usize,
    /// Present when either side is binary: `(old_bytes, new_bytes)`.
    pub binary: Option<(usize, usize)>,
}

/// Body payload for one changed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffBody {
    /// Mode changed only; content is identical.
    ModeOnly,
    /// At least one side is binary.
    Binary,
    /// Non-text or special entry notice (already escaped for display).
    Notice(String),
    /// Textual content ready for Myers unified diffing.
    Text {
        /// Old file bytes (or synthetic representation for symlinks/submodules).
        old_bytes: Vec<u8>,
        /// New file bytes (or synthetic representation for symlinks/submodules).
        new_bytes: Vec<u8>,
        /// Context lines requested for hunk grouping.
        context: usize,
    },
}

/// Computed diff for one repository path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiff {
    /// Repository-relative `/`-separated path bytes.
    pub path: Vec<u8>,
    /// Change classification.
    pub kind: FileChangeKind,
    /// Old POSIX-style mode string (e.g. `"100644"`), if present.
    pub old_mode: Option<&'static str>,
    /// New POSIX-style mode string (e.g. `"100755"`), if present.
    pub new_mode: Option<&'static str>,
    /// Precomputed statistics for `--stat`.
    pub stats: DiffStats,
    /// Diff body for unified rendering.
    pub body: DiffBody,
}

/// Returns `true` if `bytes` contains a NUL byte in its initial prefix.
pub fn is_binary(bytes: &[u8]) -> bool {
    let prefix_len = bytes.len().min(BINARY_SNIFF_LEN);
    bytes
        .get(..prefix_len)
        .is_some_and(|prefix| prefix.contains(&0))
}

/// Computes the list of [`FileDiff`]s between two flattened trees, optionally
/// filtered to `path_filters` (repository-relative `/`-separated paths).
pub fn collect_tree_diffs(
    store: &dyn ObjectStore,
    old_tree: &BTreeMap<Vec<u8>, Entry>,
    new_tree: &BTreeMap<Vec<u8>, Entry>,
    path_filters: &[Vec<u8>],
    context: usize,
) -> Result<Vec<FileDiff>, CliError> {
    let paths: BTreeSet<&[u8]> = old_tree
        .keys()
        .chain(new_tree.keys())
        .map(Vec::as_slice)
        .filter(|path| matches_filters(path, path_filters))
        .collect();

    let mut out = Vec::new();
    for path in paths {
        let old = old_tree.get(path);
        let new = new_tree.get(path);
        if let Some(file_diff) = diff_entries(store, path, old, new, context)? {
            out.push(file_diff);
        }
    }
    Ok(out)
}

/// Computes and renders the diff between two flattened trees according to `opts`.
pub fn diff_trees(
    store: &dyn ObjectStore,
    old_tree: &BTreeMap<Vec<u8>, Entry>,
    new_tree: &BTreeMap<Vec<u8>, Entry>,
    path_filters: &[Vec<u8>],
    opts: &DiffOptions,
) -> Result<String, CliError> {
    let diffs = collect_tree_diffs(store, old_tree, new_tree, path_filters, opts.context)?;
    Ok(render_diffs(&diffs, opts))
}

/// Renders a pre-collected slice of [`FileDiff`]s according to `opts`.
pub fn render_diffs(diffs: &[FileDiff], opts: &DiffOptions) -> String {
    match opts.format {
        DiffFormat::Unified => render::render_unified(diffs, opts),
        DiffFormat::Stat => render::render_stat(diffs, opts),
        DiffFormat::NameStatus => render::render_name_status(diffs),
    }
}

/// Computes a [`FileDiff`] for a single path between `old` and `new`, returning
/// `Ok(None)` when both entries are identical.
pub fn diff_entries(
    store: &dyn ObjectStore,
    path: &[u8],
    old: Option<&Entry>,
    new: Option<&Entry>,
    context: usize,
) -> Result<Option<FileDiff>, CliError> {
    if old == new {
        return Ok(None);
    }

    let old_mode = old.map(|e| entry_mode(e.kind));
    let new_mode = new.map(|e| entry_mode(e.kind));

    // Handle conflict entries explicitly before reading blobs.
    if old.is_some_and(|e| e.kind == EntryKind::Conflict)
        || new.is_some_and(|e| e.kind == EntryKind::Conflict)
    {
        let notice = match (old, new) {
            (None, Some(n)) => format!(
                "conflict entry added ({})",
                escape(n.target.render().as_bytes())
            ),
            (Some(o), None) => format!(
                "conflict entry removed ({})",
                escape(o.target.render().as_bytes())
            ),
            (Some(o), Some(n)) => format!(
                "conflict entry changed ({} -> {})",
                escape(o.target.render().as_bytes()),
                escape(n.target.render().as_bytes())
            ),
            (None, None) => String::new(),
        };
        return Ok(Some(FileDiff {
            path: path.to_vec(),
            kind: FileChangeKind::Conflict,
            old_mode,
            new_mode,
            stats: DiffStats::default(),
            body: DiffBody::Notice(notice),
        }));
    }

    // Handle opaque directory entries explicitly.
    if old.is_some_and(|e| e.kind == EntryKind::Directory)
        || new.is_some_and(|e| e.kind == EntryKind::Directory)
    {
        let kind = classify_change(old, new);
        let notice = match (old, new) {
            (None, Some(n)) => format!(
                "directory entry added ({})",
                escape(n.target.render().as_bytes())
            ),
            (Some(o), None) => format!(
                "directory entry removed ({})",
                escape(o.target.render().as_bytes())
            ),
            (Some(o), Some(n)) => format!(
                "entry changed ({} -> {})",
                kind_label(o.kind),
                kind_label(n.kind)
            ),
            (None, None) => String::new(),
        };
        return Ok(Some(FileDiff {
            path: path.to_vec(),
            kind,
            old_mode,
            new_mode,
            stats: DiffStats::default(),
            body: DiffBody::Notice(notice),
        }));
    }

    // Mode-only change between File and Executable with identical target blob.
    if let (Some(o), Some(n)) = (old, new) {
        if is_regular_file(o.kind) && is_regular_file(n.kind) && o.target == n.target {
            return Ok(Some(FileDiff {
                path: path.to_vec(),
                kind: FileChangeKind::ModeChanged,
                old_mode,
                new_mode,
                stats: DiffStats::default(),
                body: DiffBody::ModeOnly,
            }));
        }
    }

    let old_content = match old {
        Some(entry) => read_entry_content(store, entry)?,
        None => EntryContent::Text(Vec::new()),
    };
    let new_content = match new {
        Some(entry) => read_entry_content(store, entry)?,
        None => EntryContent::Text(Vec::new()),
    };

    let kind = classify_change(old, new);

    match (old_content, new_content) {
        (EntryContent::Text(old_bytes), EntryContent::Text(new_bytes)) => {
            let stats = compute_text_stats(&old_bytes, &new_bytes);
            Ok(Some(FileDiff {
                path: path.to_vec(),
                kind,
                old_mode,
                new_mode,
                stats,
                body: DiffBody::Text {
                    old_bytes,
                    new_bytes,
                    context,
                },
            }))
        }
        (old_c, new_c) => {
            let old_len = old_c.len();
            let new_len = new_c.len();
            Ok(Some(FileDiff {
                path: path.to_vec(),
                kind,
                old_mode,
                new_mode,
                stats: DiffStats {
                    insertions: 0,
                    deletions: 0,
                    binary: Some((old_len, new_len)),
                },
                body: DiffBody::Binary,
            }))
        }
    }
}

enum EntryContent {
    Text(Vec<u8>),
    Binary(usize),
}

impl EntryContent {
    fn len(&self) -> usize {
        match self {
            Self::Text(bytes) => bytes.len(),
            Self::Binary(len) => *len,
        }
    }
}

fn read_entry_content(store: &dyn ObjectStore, entry: &Entry) -> Result<EntryContent, CliError> {
    match entry.kind {
        EntryKind::File | EntryKind::Executable => {
            let bytes = read_file(store, &entry.target)?;
            if is_binary(&bytes) {
                Ok(EntryContent::Binary(bytes.len()))
            } else {
                Ok(EntryContent::Text(bytes))
            }
        }
        EntryKind::Symlink => {
            let raw_target = read_file(store, &entry.target)?;
            let escaped = escape(&raw_target);
            Ok(EntryContent::Text(
                format!("symlink -> {escaped}\n").into_bytes(),
            ))
        }
        EntryKind::Submodule => {
            let line = match store
                .get(&entry.target)
                .ok()
                .and_then(|raw| GitLink::decode(&raw).ok())
            {
                Some(link) => format!("Subproject commit {}\n", hex::encode(link.id.bytes())),
                None => format!(
                    "Subproject commit {}\n",
                    escape(entry.target.render().as_bytes())
                ),
            };
            Ok(EntryContent::Text(line.into_bytes()))
        }
        EntryKind::Conflict | EntryKind::Directory => Ok(EntryContent::Text(Vec::new())),
    }
}

fn compute_text_stats(old_bytes: &[u8], new_bytes: &[u8]) -> DiffStats {
    let old_lines = split_lines(old_bytes);
    let new_lines = split_lines(new_bytes);
    let ops = diff_lines(&old_lines, &new_lines);
    let mut insertions: usize = 0;
    let mut deletions: usize = 0;
    for op in ops {
        match op {
            EditOp::Insert(_) => insertions = insertions.saturating_add(1),
            EditOp::Delete(_) => deletions = deletions.saturating_add(1),
            EditOp::Equal(_) => {}
        }
    }
    DiffStats {
        insertions,
        deletions,
        binary: None,
    }
}

fn classify_change(old: Option<&Entry>, new: Option<&Entry>) -> FileChangeKind {
    match (old, new) {
        (None, Some(_)) => FileChangeKind::Added,
        (Some(_), None) => FileChangeKind::Deleted,
        (Some(o), Some(n)) => {
            if is_regular_file(o.kind) && is_regular_file(n.kind) {
                FileChangeKind::Modified
            } else if o.kind != n.kind {
                FileChangeKind::KindChanged
            } else {
                FileChangeKind::Modified
            }
        }
        (None, None) => FileChangeKind::Modified,
    }
}

fn is_regular_file(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

fn entry_mode(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "100644",
        EntryKind::Executable => "100755",
        EntryKind::Symlink => "120000",
        EntryKind::Submodule => "160000",
        EntryKind::Directory => "040000",
        EntryKind::Conflict => "100644",
    }
}

fn kind_label(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Executable => "executable",
        EntryKind::Symlink => "symlink",
        EntryKind::Directory => "directory",
        EntryKind::Conflict => "conflict",
        EntryKind::Submodule => "submodule",
    }
}

fn matches_filters(path: &[u8], filters: &[Vec<u8>]) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters.iter().any(|filter| {
        filter.is_empty()
            || path == filter.as_slice()
            || (path.starts_with(filter.as_slice()) && path.get(filter.len()) == Some(&b'/'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::git::{GitId, ObjectFormat};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;

    fn file_entry(store: &MemoryStore, kind: EntryKind, bytes: &[u8]) -> Entry {
        let target = store_file(
            store,
            HashAlgorithm::Sha384,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap();
        Entry { kind, target }
    }

    #[test]
    fn binary_detection_scans_prefix() {
        assert!(!is_binary(b"hello world\n"));
        assert!(is_binary(b"abc\x00def"));
        let mut late_nul = vec![b'a'; BINARY_SNIFF_LEN + 10];
        late_nul[BINARY_SNIFF_LEN + 5] = 0;
        assert!(!is_binary(&late_nul));
    }

    #[test]
    fn mode_only_flip_renders_without_hunks() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let old = file_entry(&store, EntryKind::File, b"#!/bin/sh\necho hi\n");
        let new = Entry {
            kind: EntryKind::Executable,
            target: old.target.clone(),
        };
        let mut old_tree = BTreeMap::new();
        let mut new_tree = BTreeMap::new();
        old_tree.insert(b"run.sh".to_vec(), old);
        new_tree.insert(b"run.sh".to_vec(), new);

        let rendered =
            diff_trees(&store, &old_tree, &new_tree, &[], &DiffOptions::default()).unwrap();
        assert!(rendered.contains("old mode 100644\nnew mode 100755\n"));
        assert!(!rendered.contains("@@"));
    }

    #[test]
    fn binary_file_renders_concise_notice() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let old = file_entry(&store, EntryKind::File, b"\x00\x01\x02");
        let new = file_entry(&store, EntryKind::File, b"\x00\x01\x03\x04");
        let mut old_tree = BTreeMap::new();
        let mut new_tree = BTreeMap::new();
        old_tree.insert(b"img.bin".to_vec(), old);
        new_tree.insert(b"img.bin".to_vec(), new);

        let unified =
            diff_trees(&store, &old_tree, &new_tree, &[], &DiffOptions::default()).unwrap();
        assert!(unified.contains("Binary files a/img.bin and b/img.bin differ"));
        assert!(!unified.contains('\x00'));

        let stat = diff_trees(
            &store,
            &old_tree,
            &new_tree,
            &[],
            &DiffOptions {
                format: DiffFormat::Stat,
                ..DiffOptions::default()
            },
        )
        .unwrap();
        assert!(stat.contains("Bin 3 -> 4 bytes"));
    }

    #[test]
    fn symlink_and_control_bytes_are_escaped() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let old = file_entry(&store, EntryKind::Symlink, b"target-\x1b[31m");
        let new = file_entry(&store, EntryKind::Symlink, b"target-clean");
        let mut old_tree = BTreeMap::new();
        let mut new_tree = BTreeMap::new();
        old_tree.insert(b"link\x1b[32m".to_vec(), old);
        new_tree.insert(b"link\x1b[32m".to_vec(), new);

        let unified =
            diff_trees(&store, &old_tree, &new_tree, &[], &DiffOptions::default()).unwrap();
        assert!(!unified.contains('\x1b'));
        assert!(unified.contains("link\\x1b[32m"));
        assert!(unified.contains("-symlink -> target-\\x1b[31m"));
        assert!(unified.contains("+symlink -> target-clean"));
    }

    #[test]
    fn submodule_gitlink_renders_commit_hex() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let link1 = GitLink {
            id: GitId::new(ObjectFormat::Sha1, &[0x11; 20]).unwrap(),
        };
        let link2 = GitLink {
            id: GitId::new(ObjectFormat::Sha1, &[0x22; 20]).unwrap(),
        };
        let id1 = store.put(&link1.encode().unwrap()).unwrap();
        let id2 = store.put(&link2.encode().unwrap()).unwrap();
        let mut old_tree = BTreeMap::new();
        let mut new_tree = BTreeMap::new();
        old_tree.insert(
            b"sub".to_vec(),
            Entry {
                kind: EntryKind::Submodule,
                target: id1,
            },
        );
        new_tree.insert(
            b"sub".to_vec(),
            Entry {
                kind: EntryKind::Submodule,
                target: id2,
            },
        );

        let unified =
            diff_trees(&store, &old_tree, &new_tree, &[], &DiffOptions::default()).unwrap();
        assert!(unified.contains(&format!("-Subproject commit {}", "11".repeat(20))));
        assert!(unified.contains(&format!("+Subproject commit {}", "22".repeat(20))));
    }

    #[test]
    fn name_status_and_stat_formats() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let mut old_tree = BTreeMap::new();
        let mut new_tree = BTreeMap::new();
        old_tree.insert(
            b"del.txt".to_vec(),
            file_entry(&store, EntryKind::File, b"bye\n"),
        );
        old_tree.insert(
            b"mod.txt".to_vec(),
            file_entry(&store, EntryKind::File, b"a\nb\n"),
        );
        new_tree.insert(
            b"mod.txt".to_vec(),
            file_entry(&store, EntryKind::File, b"a\nc\nd\n"),
        );
        new_tree.insert(
            b"add.txt".to_vec(),
            file_entry(&store, EntryKind::File, b"hi\n"),
        );

        let ns = diff_trees(
            &store,
            &old_tree,
            &new_tree,
            &[],
            &DiffOptions {
                format: DiffFormat::NameStatus,
                ..DiffOptions::default()
            },
        )
        .unwrap();
        assert_eq!(ns, "A\tadd.txt\nD\tdel.txt\nM\tmod.txt\n");

        let stat = diff_trees(
            &store,
            &old_tree,
            &new_tree,
            &[],
            &DiffOptions {
                format: DiffFormat::Stat,
                ..DiffOptions::default()
            },
        )
        .unwrap();
        assert!(stat.contains("3 files changed, 3 insertions(+), 2 deletions(-)"));
    }

    #[test]
    fn color_choice_respects_no_color_and_explicit_modes() {
        assert!(ColorChoice::Always.should_color());
        assert!(!ColorChoice::Never.should_color());
        let mut guard = crate::env::EnvGuard::new();
        guard.set("NO_COLOR", "1");
        assert!(!ColorChoice::Auto.should_color());
    }

    #[test]
    fn control_bytes_in_text_lines_are_sanitized() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let old = file_entry(&store, EntryKind::File, b"plain\tline\n");
        let new = file_entry(&store, EntryKind::File, b"evil\x1b[31mred\x07\n");
        let mut old_tree = BTreeMap::new();
        let mut new_tree = BTreeMap::new();
        old_tree.insert(b"notes.txt".to_vec(), old);
        new_tree.insert(b"notes.txt".to_vec(), new);

        let unified =
            diff_trees(&store, &old_tree, &new_tree, &[], &DiffOptions::default()).unwrap();
        assert!(!unified.contains('\x1b'));
        assert!(!unified.contains('\x07'));
        assert!(unified.contains("-plain\tline\n"));
        assert!(unified.contains("+evil\\x1b[31mred\\x07\n"));
    }
}
