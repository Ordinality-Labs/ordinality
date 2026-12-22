//! Snapshot: reading the working copy into a Tree (Requirements 8, 10.4 to
//! 10.6, 10.9; design.md, "CLI: snapshot").

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, Metadata};
use std::io;
use std::ops::Bound;
use std::path::Path;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{check_entry_name, Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::git::{binary::Git, colocate, config, index, MAX_EXCLUDE_FILE_BYTES};
use crate::keys::Signer;
use crate::ops::{record, OpIndex};
use crate::repo::Repo;
use crate::wc::file_kind;
use crate::wc::ignore::{git_excludes, ExcludeSource, IgnoreRules};
use crate::wc::portable::{fold_key, is_hfs_repository_alias, portability_warnings, Problem};
use crate::wc::state::{mtime_ns, reason, Entry, PathState, WcRecord, WcState};
use crate::wc::tree::{build_tree, flatten, join, validate, EmptyDirs};

/// Something a Snapshot skipped or kept, named for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// A file or directory couldn't be read; its previous entries were kept
    /// (Requirement 8.8).
    Unreadable {
        /// The path, `/`-separated.
        path: Vec<u8>,
        /// The error, as text.
        error: String,
    },
    /// A directory below the root holds `.sor` or `.git`; its previous
    /// entries were kept (Requirement 8.5).
    NestedRepository {
        /// The directory.
        path: Vec<u8>,
    },
    /// A socket, device or FIFO; its previous entries were kept.
    OtherKind {
        /// The path.
        path: Vec<u8>,
    },
    /// A name a Tree can't hold, a repository alias, or on Windows one
    /// that isn't valid Unicode (Requirement 10.6); skipped.
    BadName {
        /// The path, escaped where it isn't UTF-8.
        path: Vec<u8>,
    },
    /// An Unmaterialized_Path's entry was kept over what the disk has there
    /// (Requirement 8.9).
    UnmaterializedKept {
        /// The path.
        path: Vec<u8>,
    },
    /// A new path that another supported platform can't hold as it is
    /// (Requirement 10.9). It is still recorded.
    Portability {
        /// The path.
        path: Vec<u8>,
        /// Why.
        problem: Problem,
    },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { path, error } => {
                write!(f, "can't read {}, keeping it as it was: {error}", escape(path))
            }
            Self::NestedRepository { path } => write!(
                f,
                "{} holds another repository, keeping it as it was",
                escape(path)
            ),
            Self::OtherKind { path } => write!(
                f,
                "{} is not a file, directory or symlink, keeping it as it was",
                escape(path)
            ),
            Self::BadName { path } => write!(f, "skipping {}: name not allowed", escape(path)),
            Self::UnmaterializedKept { path } => write!(
                f,
                "{} couldn't be written on this disk; keeping the recorded version, not what is there now",
                escape(path)
            ),
            Self::Portability { path, problem } => write!(
                f,
                "{} may not work on other systems: {}",
                escape(path),
                problem.reason()
            ),
        }
    }
}

/// What a Snapshot did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotReport {
    /// The snapshot Operation's Op_ID, or `None` when nothing changed
    /// (Requirements 8.2, 8.3).
    pub op: Option<ObjectId>,
    /// Untracked files over `max_new_file_size` that weren't added, with
    /// their sizes (Requirement 8.11).
    pub too_large: Vec<(Vec<u8>, u64)>,
    /// Warnings, in the order found.
    pub warnings: Vec<Warning>,
}

/// Reads the working copy and records a snapshot Operation if it changed
/// (design.md, "CLI: snapshot"). Returns the Op_ID, or `None` when nothing
/// changed. Warnings go to standard error.
pub fn snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
) -> Result<Option<ObjectId>, CliError> {
    let report = snapshot_with(repo, idx, signer, &[])?;
    for w in &report.warnings {
        eprintln!("ord: warning: {w}");
    }
    Ok(report.op)
}

/// [`snapshot`], adding the untracked paths in `include` (and below them)
/// whatever their size (`ord save --include`, Requirement 8.11), and
/// returning the warnings and too-large files instead of printing them.
/// Paths are relative to the root, `/`-separated.
///
/// 1. Walks the root with `read_dir`, entries in name-byte order.
/// 2. Skips `.sor` and `.git` everywhere, `.sor-init-*` at the root, nested
///    repositories (keeping their tracked entries) and ignored untracked paths.
/// 3. Records each file (reusing the WC_State Object_ID on the fast path),
///    symlink and directory; keeps the previous entries of anything it can't read.
/// 4. Adds back Unmaterialized_Paths, untouched conflict files and Pending_Paths
///    whose disk content is unchanged.
/// 5. Builds the Trees and, if the root differs, records a snapshot Operation.
/// 6. Warns about new unportable paths and rewrites WC_State.
pub fn snapshot_with(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    include: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let scan = scan_revision_with_preserved(repo, idx, include, &[])?;
    record_scan(repo, idx, signer, scan)
}

/// [`snapshot_with`] that preserves the existing `EntryKind::Conflict` entries
/// and `WC_State` records for `preserve_conflicts` instead of auto-resolving
/// them if edited on disk. Used by `ord resolve` so unrelated working-copy
/// edits are snapshotted safely while targeted conflicts remain intact.
pub fn snapshot_preserving_conflicts(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    preserve_conflicts: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let scan = scan_revision_with_preserved(repo, idx, &[], preserve_conflicts)?;
    record_scan(repo, idx, signer, scan)
}

/// Commits a [`RevisionScan`]: records `op_type::SNAPSHOT` when the working
/// copy changed, saves `WC_State` when needed, and returns the resulting
/// [`SnapshotReport`].
pub fn record_scan(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    scan: RevisionScan,
) -> Result<SnapshotReport, CliError> {
    let RevisionScan {
        changed,
        state,
        save_state,
        mut report,
    } = scan;
    let did_change = changed.is_some();
    if let Some((view, rev)) = changed {
        report.op = Some(record(
            repo,
            idx,
            signer,
            op_type::SNAPSHOT,
            &view,
            std::slice::from_ref(&rev),
            None,
        )?);
    }
    if did_change || save_state {
        state.save(repo)?;
    }
    Ok(report)
}

/// What [`scan_revision`] found, before any Operation is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionScan {
    /// When the Working_Copy's Tree differs: the new View and the new
    /// Revision it names, both already stored and flushed.
    pub changed: Option<(View, ObjectId)>,
    /// The new WC_State, not yet saved. Save it only after the Operation
    /// naming the Revision is appended: until then it describes files the
    /// Operation_Log doesn't hold, and Checkout would replace them unrescued.
    pub state: WcState,
    /// Whether [`record_scan`] must save `state` to disk: true when the working
    /// copy changed, `wc-state` did not yet exist on disk, `records` differ, or
    /// any record newly satisfies [`WcState::is_fresh`] under the new
    /// `written_ms`.
    pub(crate) save_state: bool,
    /// Warnings and too-large files; `op` is `None`.
    pub report: SnapshotReport,
}

#[cfg(any(test, feature = "test-utils"))]
impl RevisionScan {
    /// Constructs a synthetic [`RevisionScan`] for tests without widening
    /// `save_state` visibility in production builds.
    pub fn synthetic(
        changed: Option<(View, ObjectId)>,
        state: WcState,
        report: SnapshotReport,
    ) -> Self {
        Self {
            changed,
            state,
            save_state: true,
            report,
        }
    }
}

/// Git's working-copy rules for one Snapshot (Requirements 11.1, 11.3).
struct GitWcRules {
    /// Read a plain file whose bytes equal a symlink's target back as that
    /// symlink: always on Windows, elsewhere when `core.symlinks` is false.
    symlinks_as_files: bool,
    /// Skip-worktree paths Git's sparse checkout marked, excluding the
    /// Bridge's own marks.
    sparse: Vec<Vec<u8>>,
}

/// Reads the Git settings and sparse-checkout marks a Snapshot needs. A
/// Repository that isn't colocated, or whose bridge is off because Git is
/// missing or refused ownership, has only the Windows rule. `sparse_paths`
/// itself starts no Git process when sparse checkout is off.
fn git_wc_rules(repo: &Repo) -> Result<GitWcRules, CliError> {
    let mut rules = GitWcRules {
        symlinks_as_files: cfg!(windows),
        sparse: Vec::new(),
    };
    if !colocate::is_colocated(repo) {
        return Ok(rules);
    }
    let cached = config::read_cache_valid(repo);
    let (git, cfg) = if let Some(cfg) = cached {
        rules.symlinks_as_files |= !cfg.symlinks;
        let sparse_file = repo
            .root()
            .join(".git/info/sparse-checkout")
            .try_exists()
            .unwrap_or(false);
        if !cfg.sparse_checkout && !sparse_file {
            return Ok(rules);
        }
        match Git::find(repo.root()) {
            Ok(git) => (git, cfg),
            Err(_) => return Ok(rules),
        }
    } else {
        let git = match Git::find(repo.root()) {
            Ok(git) => git,
            Err(_) => return Ok(rules),
        };
        let cfg = match config::read(&git, repo) {
            Ok(cfg) => cfg,
            Err(CliError::GitOwnershipRefused(_)) => return Ok(rules),
            Err(error) => return Err(error),
        };
        rules.symlinks_as_files |= !cfg.symlinks;
        (git, cfg)
    };
    let sparse = index::sparse_paths(&git, &cfg)?;
    if !sparse.is_empty() {
        let bridge = index::bridge_marked(repo)?;
        rules.sparse = sparse
            .into_iter()
            .filter(|path| !bridge.contains(path))
            .collect();
    }
    Ok(rules)
}

/// Steps 1 to 6 of [`snapshot_with`] without recording an Operation or
/// saving WC_State, for callers that record another Operation type with
/// the new Revision (a run closed Operation, Requirement 13.10).
pub fn scan_revision(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
) -> Result<RevisionScan, CliError> {
    scan_revision_with_preserved(repo, idx, include, &[])
}

fn scan_revision_with_preserved(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
) -> Result<RevisionScan, CliError> {
    let batch = repo.store().batch();
    let scan = scan_revision_with_store_and_preserved(
        repo,
        idx,
        include,
        preserve_conflicts,
        &batch,
        None,
    )?;
    batch.finish()?;
    Ok(scan)
}

/// [`scan_revision`] over a caller-supplied object store. Objects written
/// while scanning remain the caller's responsibility; no batch is finished
/// here.
pub(crate) fn scan_revision_with_store(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_at(repo, idx, include, scan_store, None)
}

/// [`scan_revision`] over a caller-supplied object store with an optional
/// explicit revision timestamp. Objects written while scanning remain the
/// caller's responsibility; no batch is finished here.
pub(crate) fn scan_revision_with_store_at(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_preserved(repo, idx, include, &[], scan_store, change_time)
}

fn scan_revision_with_store_and_preserved(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
) -> Result<RevisionScan, CliError> {
    let started = SystemClock.now();
    let store = repo.store();
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "snapshot needs the init operation first",
        ))?;
    let view = View::decode(&store.get(&view_id)?).map_err(KernelError::from)?;
    let old_rev = Change::decode(&store.get(&view.working_copy)?).map_err(KernelError::from)?;
    let old_root = Tree::decode(&store.get(&old_rev.tree)?).map_err(KernelError::from)?;
    let mut old = BTreeMap::new();
    let mut opaque = Vec::new();
    // Empty-directory markers can carry Git foreign-only structure that the
    // filesystem scan cannot observe; keep them as opaque entries.
    flatten(
        store,
        &old_root,
        &mut old,
        Some(&mut opaque),
        EmptyDirs::Keep,
    )?;
    let old_state_on_disk = WcState::load_optional(repo)?;
    let state_existed = old_state_on_disk.is_some();
    let old_state = old_state_on_disk.unwrap_or_default();

    let resolved_include: Vec<Vec<u8>> = if repo.config().case_insensitive {
        include
            .iter()
            .map(|p| resolve_include_path(repo.root(), p))
            .collect()
    } else {
        include.to_vec()
    };
    let git_rules = git_wc_rules(repo)?;
    let mut skip_paths: BTreeSet<Vec<u8>> = git_rules.sparse.iter().cloned().collect();
    let mut kept = git_rules.sparse;
    for path in preserve_conflicts {
        if old
            .get(path)
            .is_some_and(|entry| entry.kind == EntryKind::Conflict)
        {
            kept.push(path.clone());
            skip_paths.insert(path.clone());
            if repo.config().case_insensitive {
                skip_paths.insert(resolve_include_path(repo.root(), path));
            }
        }
    }
    let mut scan = Scan {
        batch: scan_store,
        alg: repo.config().hash,
        params: ChunkerParams::default(),
        max_new: repo.config().max_new_file_size,
        include: &resolved_include,
        old: &old,
        old_state: &old_state,
        rules: IgnoreRules::new(),
        symlinks_as_files: git_rules.symlinks_as_files,
        skip_paths,
        new: BTreeMap::new(),
        new_state: WcState::new(started),
        seen: HashSet::new(),
        kept,
        report: SnapshotReport::default(),
    };
    // Requirement 5.1: a Repository with a Colocated_Git also reads Git's own
    // exclude files, below every `.gitignore`.
    let excludes_read = scan.add_excludes(repo.root(), repo.dir());
    // Steps 1 to 3.
    if excludes_read {
        scan.walk(repo.root(), b"", false)?;
    }
    // Step 4.
    scan.add_back(&opaque);
    // Step 5.
    let root = build_tree(scan_store, &scan.new)?;
    let Scan {
        new,
        new_state,
        mut report,
        ..
    } = scan;
    let changed = if root != old_rev.tree {
        let tree = Tree::decode(&scan_store.get(&root)?).map_err(KernelError::from)?;
        validate(scan_store, &tree)?;
        let change = Change {
            id: old_rev.id,
            parents: old_rev.parents.clone(),
            predecessors: vec![view.working_copy.clone()],
            tree: root,
            description: old_rev.description.clone(),
            time: change_time.unwrap_or_else(|| SystemClock.now()),
        };
        let rev = scan_store.put(&change.encode()?)?;
        let new_view =
            View::new_with_tags(rev.clone(), view.branches().to_vec(), view.tags().to_vec())?;
        scan_store.put(&new_view.encode()?)?;
        Some((new_view, rev))
    } else {
        None
    };
    // Step 6.
    if new.keys().any(|p| !old.contains_key(p)) {
        let paths: Vec<Vec<u8>> = new.keys().cloned().collect();
        for (path, problem) in portability_warnings(repo.root(), &paths) {
            if !old.contains_key(&path) {
                report.warnings.push(Warning::Portability { path, problem });
            }
        }
    }
    let records_changed = old_state.records != new_state.records;
    let gains_freshness = !records_changed
        && new_state.records.values().any(|rec| {
            !old_state.is_fresh(rec, rec.size, rec.mtime_ns)
                && new_state.is_fresh(rec, rec.size, rec.mtime_ns)
        });
    let save_state = changed.is_some() || !state_existed || records_changed || gains_freshness;
    Ok(RevisionScan {
        changed,
        state: new_state,
        save_state,
        report,
    })
}

/// `path` as a warning names it: relative to the root when it is inside it,
/// `/`-separated.
fn shown_path(root: &Path, path: &Path) -> Vec<u8> {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let mut bytes = rel.as_os_str().as_encoded_bytes().to_vec();
    if cfg!(windows) {
        for b in &mut bytes {
            if *b == b'\\' {
                *b = b'/';
            }
        }
    }
    bytes
}

/// Resolves one `include` path against actual on-disk directory entries for
/// case-insensitive repositories: prefers an exact match per component and
/// falls back to an unambiguous case-folded match. Leaves the path unchanged
/// when no unambiguous match exists or when an intermediate component is not
/// a real directory (never traverses symlinks).
fn resolve_include_path(root: &Path, path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return Vec::new();
    }
    let mut dir = root.to_path_buf();
    let mut resolved = Vec::with_capacity(path.len());
    let mut comps = path.split(|&b| b == b'/').peekable();
    while let Some(comp) = comps.next() {
        let Ok(entries) = list_dir(&dir) else {
            return path.to_vec();
        };
        let matched = if let Some((_, os)) = entries
            .iter()
            .find(|(name, _)| name.as_deref() == Some(comp))
        {
            (comp, os)
        } else {
            let wanted = fold_key(comp);
            let mut folded = entries.iter().filter_map(|(name, os)| {
                let name = name.as_deref()?;
                (fold_key(name) == wanted).then_some((name, os))
            });
            let Some(first) = folded.next() else {
                return path.to_vec();
            };
            if folded.next().is_some() {
                return path.to_vec();
            }
            first
        };
        if is_hfs_repository_alias(matched.0) {
            return path.to_vec();
        }
        if !resolved.is_empty() {
            resolved.push(b'/');
        }
        resolved.extend_from_slice(matched.0);
        if comps.peek().is_some() {
            dir.push(matched.1);
            let Ok(meta) = fs::symlink_metadata(&dir) else {
                return path.to_vec();
            };
            let ft = meta.file_type();
            if !ft.is_dir() || ft.is_symlink() {
                return path.to_vec();
            }
        }
    }
    resolved
}

/// Whether `path` is `prefix` or below it; every path is below the root `b""`.
fn under(path: &[u8], prefix: &[u8]) -> bool {
    prefix.is_empty()
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b'/'))
}

/// Every proper ancestor directory of `path`, shallowest first.
fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i))
}

/// The keys of `map` at `path` and below it.
fn keys_under<V>(map: &BTreeMap<Vec<u8>, V>, path: &[u8]) -> Vec<Vec<u8>> {
    if path.is_empty() {
        return map.keys().cloned().collect();
    }
    // Keys below `path` sort from `path/` up to, not including, `path0`.
    let lo = join(path, b"");
    let mut hi = path.to_vec();
    hi.push(b'0');
    let mut keys: Vec<Vec<u8>> = map
        .range::<[u8], _>((
            Bound::Included(lo.as_slice()),
            Bound::Excluded(hi.as_slice()),
        ))
        .map(|(k, _)| k.clone())
        .collect();
    if map.contains_key(path) {
        keys.push(path.to_vec());
    }
    keys
}

/// A file name as Tree bytes: the raw bytes on Unix, UTF-8 elsewhere, or
/// `None` when the name isn't valid Unicode (Requirement 10.6).
#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

/// Stores `data` as one Blob, never chunked: symlink targets (Requirement 8.4).
fn store_blob(store: &dyn ObjectStore, data: &[u8]) -> Result<ObjectId, CliError> {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.bytes(data);
    Ok(store.put(&e.finish()?)?)
}

/// What reading a file gave.
enum Read {
    /// Stored, with the number of bytes read.
    Stored(ObjectId, u64),
    /// It vanished after it was listed.
    Gone,
    /// It couldn't be read; already recorded as unreadable.
    Failed,
}

/// One Snapshot's working state.
struct Scan<'a> {
    batch: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    params: ChunkerParams,
    max_new: u64,
    include: &'a [Vec<u8>],
    /// The Working_Copy_Change's Tree, by path.
    old: &'a BTreeMap<Vec<u8>, Entry>,
    old_state: &'a WcState,
    rules: IgnoreRules,
    /// Whether plain files written for symlinks read back as symlinks.
    symlinks_as_files: bool,
    /// Paths kept from the previous Tree without reading disk (Git sparse
    /// checkout skip-worktree paths and targeted conflict paths preserved for
    /// `ord resolve`).
    skip_paths: BTreeSet<Vec<u8>>,
    /// The new Tree, by path.
    new: BTreeMap<Vec<u8>, Entry>,
    new_state: WcState,
    /// Every path found on disk.
    seen: HashSet<Vec<u8>>,
    /// Paths whose previous entries and records are kept as they were.
    kept: Vec<Vec<u8>>,
    report: SnapshotReport,
}

impl Scan<'_> {
    fn warn(&mut self, w: Warning) {
        self.report.warnings.push(w);
    }

    /// Keeps `path`'s previous entries and records, and warns (Requirement 8.8).
    fn unreadable(&mut self, path: &[u8], error: &dyn fmt::Display) {
        self.kept.push(path.to_vec());
        self.warn(Warning::Unreadable {
            path: path.to_vec(),
            error: error.to_string(),
        });
    }

    /// Whether the Working_Copy_Change's Tree has a non-directory entry at
    /// `path` or below, or WC_State has a Checkout record there (a Pending_Path
    /// that Checkout wanted removed has no entry, but must still be looked at).
    fn tracked_under(&self, path: &[u8]) -> bool {
        keys_under(self.old, path).iter().any(|k| {
            self.old
                .get(k)
                .is_some_and(|entry| entry.kind != EntryKind::Directory)
        }) || keys_under(&self.old_state.records, path).iter().any(|k| {
            self.old_state
                .records
                .get(k)
                .is_some_and(|r| !matches!(r.state, PathState::Normal(_)))
        })
    }

    /// Whether the old Tree has a non-directory entry exactly at `path`.
    /// Empty-directory markers are Git round-trip metadata, not tracked file
    /// content, so they do not make a replacement file tracked.
    fn has_nondirectory_entry(&self, path: &[u8]) -> bool {
        self.old
            .get(path)
            .is_some_and(|entry| entry.kind != EntryKind::Directory)
    }

    /// Puts `entry` at `path`, removing new entries and records at, below and
    /// above it. Returns whether any were removed.
    fn put_entry(&mut self, path: Vec<u8>, entry: Entry) -> bool {
        let mut gone = keys_under(&self.new, &path);
        gone.extend(
            ancestors(&path)
                .filter(|a| self.new.contains_key(*a))
                .map(<[u8]>::to_vec),
        );
        for k in &gone {
            self.new.remove(k);
            // A record for displaced disk content would tell Checkout it is
            // stored in the Tree, so it would replace it without a rescue.
            self.new_state.records.remove(k);
        }
        self.new.insert(path, entry);
        !gone.is_empty()
    }

    /// Adds the Repository's Git exclude files, when it has a Colocated_Git
    /// (Requirement 5.1): `.git/info/exclude` and the file `core.excludesFile`
    /// names, below every `.gitignore`. A Repository that isn't colocated has
    /// none, and its Snapshot reads no Git file at all.
    ///
    /// Returns `false` when one of them can't be read: its patterns are
    /// missing, so the files it would keep out could come in, and the caller
    /// keeps the whole working copy as it was instead, as for an unreadable
    /// `.gitignore`.
    fn add_excludes(&mut self, root: &Path, sor_dir: &Path) -> bool {
        let Some(files) = git_excludes(root, sor_dir) else {
            return true;
        };
        for (source, path) in &files {
            let read = match source {
                ExcludeSource::InfoExclude => read_bounded(path, MAX_EXCLUDE_FILE_BYTES),
                ExcludeSource::ExcludesFile => {
                    read_bounded_following_symlinks(path, MAX_EXCLUDE_FILE_BYTES)
                }
            };
            match read {
                Ok(BoundedFile::Bytes(contents)) => self.rules.add_exclude_file(*source, &contents),
                Ok(BoundedFile::NotFound) => {}
                Ok(BoundedFile::NotRegular) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path),
                        error: "expected a regular file".to_string(),
                    });
                    return false;
                }
                Ok(BoundedFile::TooLarge) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path),
                        error: format!("exceeds maximum size of {MAX_EXCLUDE_FILE_BYTES} bytes"),
                    });
                    return false;
                }
                Err(e) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path),
                        error: e.to_string(),
                    });
                    return false;
                }
            }
        }
        true
    }

    /// Steps 1 to 3 for the directory `abs`, at `rel` (`b""` for the root).
    /// `ignored` says whether an ancestor is ignored.
    fn walk(&mut self, abs: &Path, rel: &[u8], ignored: bool) -> Result<(), CliError> {
        let names = match list_dir(abs) {
            Ok(n) => n,
            Err(e) => {
                self.unreadable(rel, &e);
                return Ok(());
            }
        };
        // A `.gitignore` this directory can't read would let ignored files in,
        // so the whole directory is kept as it was instead.
        // It is opened by name rather than matched in the listing, so the
        // disk's own name rules apply: a case-insensitive disk finds
        // `.GitIgnore` too, as Git does there.
        if !ignored {
            let file = abs.join(".gitignore");
            match fs::symlink_metadata(&file).and_then(|m| {
                if m.is_file() {
                    fs::read(&file).map(Some)
                } else {
                    Ok(None)
                }
            }) {
                Ok(Some(c)) => self.rules.add_file(rel, &c),
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    self.unreadable(rel, &format_args!(".gitignore: {e}"));
                    return Ok(());
                }
            }
        }
        for (name, os) in names {
            let Some(name) = name else {
                let lossy = os.to_string_lossy().into_owned().into_bytes();
                self.warn(Warning::BadName {
                    path: join(rel, &lossy),
                });
                continue;
            };
            if name == b".sor"
                || name == b".git"
                || (rel.is_empty() && name.starts_with(b".sor-init-"))
            {
                continue;
            }
            let path = join(rel, &name);
            let hfs_alias = is_hfs_repository_alias(&name);
            if check_entry_name(&name).is_err() || hfs_alias {
                if hfs_alias && self.tracked_under(&path) {
                    self.kept.push(path.clone());
                }
                self.warn(Warning::BadName { path });
                continue;
            }
            self.entry(&abs.join(&os), path, ignored)?;
        }
        Ok(())
    }

    /// Step 3 for one directory entry.
    fn entry(&mut self, abs: &Path, path: Vec<u8>, ignored: bool) -> Result<(), CliError> {
        // Git's sparse checkout or `ord resolve`'s preserved conflict list owns
        // this path. It is added back from the Tree in step 4, whatever is or
        // is not on disk here.
        if self.skip_paths.contains(&path) {
            return Ok(());
        }
        let meta = match fs::symlink_metadata(abs) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                self.seen.insert(path.clone());
                self.unreadable(&path, &e);
                return Ok(());
            }
        };
        self.seen.insert(path.clone());
        let ft = meta.file_type();
        if ft.is_dir() {
            match nested_repository(abs) {
                Ok(false) => {}
                Ok(true) => {
                    if self.tracked_under(&path) {
                        self.kept.push(path.clone());
                        self.warn(Warning::NestedRepository { path });
                    }
                    return Ok(());
                }
                Err(e) => {
                    self.unreadable(&path, &e);
                    return Ok(());
                }
            }
            // A Submodule_Entry is kept whole and its path is not entered,
            // whatever the submodule checkout holds (Requirement 11.2).
            if self
                .old
                .get(&path)
                .is_some_and(|entry| entry.kind == EntryKind::Submodule)
            {
                return Ok(());
            }
            let ignored = ignored || self.rules.is_ignored_entry(&path, true);
            if ignored && !self.tracked_under(&path) {
                return Ok(());
            }
            return self.walk(abs, &path, ignored);
        }
        // A file or link has nothing below it, so only an entry or a
        // Checkout record at exactly this path makes it tracked.
        let ignored = ignored || self.rules.is_ignored_entry(&path, false);
        let checkout_record = self
            .old_state
            .records
            .get(&path)
            .is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
        if ignored && !self.has_nondirectory_entry(&path) && !checkout_record {
            return Ok(());
        }
        // Step 4 keeps an Unmaterialized_Path's entry over whatever is here,
        // file, link or anything else, and warns.
        if let Some(PathState::Unmaterialized { .. }) =
            self.old_state.records.get(&path).map(|r| &r.state)
        {
            return Ok(());
        }
        if ft.is_symlink() {
            self.symlink(abs, path, &meta)
        } else if ft.is_file() {
            self.file(abs, path, &meta)
        } else {
            // A socket, device or FIFO: nothing to read, so the previous
            // entry stays rather than reading as deleted.
            self.kept.push(path.clone());
            self.warn(Warning::OtherKind { path });
            Ok(())
        }
    }

    fn symlink(&mut self, abs: &Path, path: Vec<u8>, meta: &Metadata) -> Result<(), CliError> {
        let target = match fs::read_link(abs) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.seen.remove(&path);
                return Ok(());
            }
            Err(e) => {
                self.unreadable(&path, &e);
                return Ok(());
            }
        };
        let Some(bytes) = os_bytes(target.as_os_str()) else {
            self.unreadable(&path, &"the link target isn't valid Unicode");
            return Ok(());
        };
        let target = store_blob(self.batch, &bytes)?;
        let entry = Entry {
            kind: EntryKind::Symlink,
            target,
        };
        self.record(
            path,
            PathState::Normal(entry.clone()),
            entry,
            meta.len(),
            mtime_ns(meta),
        );
        Ok(())
    }

    /// Reads and stores the file, unless the record `known` describes it
    /// (Requirement 8.7), in which case `known_id` is its content.
    fn content(
        &mut self,
        abs: &Path,
        path: &[u8],
        meta: &Metadata,
        known: Option<(&WcRecord, &ObjectId)>,
        link: bool,
    ) -> Result<Read, CliError> {
        if let Some((rec, id)) = known {
            if self.old_state.is_fresh(rec, meta.len(), mtime_ns(meta)) {
                return Ok(Read::Stored(id.clone(), meta.len()));
            }
        }
        // shortcut: store_file takes a slice, so a file is read whole into
        // memory; add streaming when tracked files over a few hundred MiB matter.
        match fs::read(abs) {
            Ok(data) => {
                let id = if link {
                    store_blob(self.batch, &data)?
                } else {
                    store_file(self.batch, self.alg, &data, &self.params)?
                };
                Ok(Read::Stored(
                    id,
                    u64::try_from(data.len()).unwrap_or(u64::MAX),
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.seen.remove(path);
                Ok(Read::Gone)
            }
            Err(e) => {
                self.unreadable(path, &e);
                Ok(Read::Failed)
            }
        }
    }

    fn record(&mut self, path: Vec<u8>, state: PathState, entry: Entry, size: u64, mtime_ns: u64) {
        self.new_state.records.insert(
            path.clone(),
            WcRecord {
                state,
                size,
                mtime_ns,
            },
        );
        self.new.insert(path, entry);
    }

    fn file(&mut self, abs: &Path, path: Vec<u8>, meta: &Metadata) -> Result<(), CliError> {
        let mtime = mtime_ns(meta);
        let old_state = self.old_state;
        let rec = old_state.records.get(&path);
        let state = rec.map(|r| &r.state);
        let old_entry = self.old.get(&path);
        let kind = file_kind::classify_regular_file(meta, old_entry.map(|e| e.kind));
        let git_link_target =
            if self.symlinks_as_files && !matches!(state, Some(PathState::SymlinkAsFile { .. })) {
                old_entry
                    .filter(|entry| entry.kind == EntryKind::Symlink)
                    .map(|entry| entry.target.clone())
            } else {
                None
            };
        let known = match (rec, state) {
            (Some(r), Some(PathState::Normal(e))) if e.kind == kind => Some((r, &e.target)),
            (Some(r), Some(s)) if !matches!(s, PathState::Normal(_)) => {
                s.disk_content().map(|id| (r, id))
            }
            _ => None,
        };
        // Pending_Paths, conflicts and links written as files are Checkout's
        // own, so the size cap is only for plain untracked files.
        if matches!(state, None | Some(PathState::Normal(_)))
            && !self.has_nondirectory_entry(&path)
            && self.max_new != 0
            && meta.len() > self.max_new
            && !self.include.iter().any(|p| under(&path, p))
        {
            self.report.too_large.push((path, meta.len()));
            return Ok(());
        }
        // A link target is always one blob, whatever its size (Requirement 8.4).
        let link = matches!(state, Some(PathState::SymlinkAsFile { .. }));
        let (id, size) = match self.content(abs, &path, meta, known, link)? {
            Read::Stored(id, size) => (id, size),
            Read::Gone | Read::Failed => return Ok(()),
        };
        // On Windows, or when Git checks symlinks out as plain files, a file
        // holding exactly the symlink target is still that symlink
        // (Requirement 11.1).
        if git_link_target.as_ref() == Some(&id) {
            let entry = Entry {
                kind: EntryKind::Symlink,
                target: id.clone(),
            };
            // Unlike a symlink Checkout itself had to write as a file, this
            // is only Git's placeholder while the platform rule applies. A
            // normal record makes a later ordinary file read as a file again
            // when `core.symlinks` is enabled.
            self.record(path, PathState::Normal(entry.clone()), entry, size, mtime);
            return Ok(());
        }
        match state {
            // Unchanged since Checkout couldn't replace it: keep what it wanted
            // (Requirement 8.12).
            Some(PathState::Pending {
                wanted,
                disk,
                reason,
            }) if *disk == id => {
                let carried = PathState::Pending {
                    wanted: wanted.clone(),
                    disk: disk.clone(),
                    reason: reason.clone(),
                };
                self.new_state.records.insert(
                    path.clone(),
                    WcRecord {
                        state: carried,
                        size,
                        mtime_ns: mtime,
                    },
                );
                if let Some(w) = wanted {
                    self.new.insert(path, w.clone());
                }
            }
            // Untouched since Checkout wrote it (Requirement 8.10).
            Some(PathState::ConflictWritten { conflict, written })
                if written.as_ref() == Some(&id) =>
            {
                let entry = Entry {
                    kind: EntryKind::Conflict,
                    target: conflict.clone(),
                };
                let carried = PathState::ConflictWritten {
                    conflict: conflict.clone(),
                    written: written.clone(),
                };
                self.record(path, carried, entry, size, mtime);
            }
            // A link written as a plain file reads back as the link (Requirement 10.5).
            Some(PathState::SymlinkAsFile { .. }) => {
                let entry = Entry {
                    kind: EntryKind::Symlink,
                    target: id.clone(),
                };
                self.record(
                    path,
                    PathState::SymlinkAsFile { target: id },
                    entry,
                    size,
                    mtime,
                );
            }
            _ => {
                let entry = Entry { kind, target: id };
                self.record(path, PathState::Normal(entry.clone()), entry, size, mtime);
            }
        }
        Ok(())
    }

    /// Whether scanning or another keep rule already put a structurally
    /// overlapping entry in the new Tree.
    fn overlaps_new_entry(&self, path: &[u8]) -> bool {
        !keys_under(&self.new, path).is_empty()
            || ancestors(path).any(|ancestor| self.new.contains_key(ancestor))
    }

    /// Step 4, and the paths kept in step 3.
    fn add_back(&mut self, opaque: &[Vec<u8>]) {
        let old = self.old;
        let old_state = self.old_state;
        for prefix in std::mem::take(&mut self.kept) {
            for k in keys_under(old, &prefix) {
                if let Some(e) = old.get(&k) {
                    self.put_entry(k, e.clone());
                }
            }
            for k in keys_under(&old_state.records, &prefix) {
                if let Some(r) = old_state.records.get(&k) {
                    // Not looked at now, so never trusted without reading.
                    let rec = WcRecord {
                        mtime_ns: 0,
                        ..r.clone()
                    };
                    self.new_state.records.insert(k, rec);
                }
            }
        }
        for path in opaque {
            let Some(e) = old.get(path) else {
                continue;
            };
            if e.kind != EntryKind::Submodule {
                if e.kind == EntryKind::Directory && self.overlaps_new_entry(path) {
                    continue;
                }
                self.put_entry(path.clone(), e.clone());
                continue;
            }
            // Checkout never writes a submodule, so it is an
            // Unmaterialized_Path even without Checkout's record, never a
            // deletion. A record already there is kept, but its entry follows
            // the current Tree: the record may have been written for an older
            // submodule commit before a restore that Checkout did not touch.
            if let Some(rec) = old_state
                .records
                .get(path)
                .filter(|r| matches!(r.state, PathState::Unmaterialized { .. }))
            {
                let kept = self.new.get(path) == Some(e);
                let displaced = self.put_entry(path.clone(), e.clone());
                if !kept && (displaced || self.seen.contains(path)) {
                    self.warn(Warning::UnmaterializedKept { path: path.clone() });
                }
                if let PathState::Unmaterialized { reason: why, .. } = &rec.state {
                    self.new_state.records.insert(
                        path.clone(),
                        WcRecord {
                            state: PathState::Unmaterialized {
                                entry: e.clone(),
                                reason: why.clone(),
                            },
                            size: 0,
                            mtime_ns: 0,
                        },
                    );
                }
                continue;
            }
            // Already put back as part of a nested repository's kept entries.
            let kept = self.new.get(path) == Some(e);
            let displaced = self.put_entry(path.clone(), e.clone());
            if !kept && (displaced || self.seen.contains(path)) {
                self.warn(Warning::UnmaterializedKept { path: path.clone() });
            }
            self.new_state.records.insert(
                path.clone(),
                WcRecord {
                    state: PathState::Unmaterialized {
                        entry: e.clone(),
                        reason: reason::UNSUPPORTED_KIND.to_vec(),
                    },
                    size: 0,
                    mtime_ns: 0,
                },
            );
        }
        for (path, rec) in &old_state.records {
            if self.new_state.records.contains_key(path) {
                continue;
            }
            let keep = match &rec.state {
                // Requirement 8.9.
                PathState::Unmaterialized { entry, .. } => {
                    let displaced = self.put_entry(path.clone(), entry.clone());
                    if displaced || self.seen.contains(path) {
                        self.warn(Warning::UnmaterializedKept { path: path.clone() });
                    }
                    true
                }
                // Not on disk at all: a Pending_Path's file gone missing is
                // not a deletion to record (Requirement 8.12), and a conflict
                // that Checkout wrote no file for is untouched (Requirement 8.10).
                PathState::Pending {
                    wanted: Some(w), ..
                } if !self.seen.contains(path) => {
                    self.put_entry(path.clone(), w.clone());
                    true
                }
                PathState::ConflictWritten {
                    conflict,
                    written: None,
                } if !self.seen.contains(path) => {
                    let entry = Entry {
                        kind: EntryKind::Conflict,
                        target: conflict.clone(),
                    };
                    self.put_entry(path.clone(), entry);
                    true
                }
                _ => false,
            };
            if keep {
                let rec = WcRecord {
                    mtime_ns: 0,
                    ..rec.clone()
                };
                self.new_state.records.insert(path.clone(), rec);
            }
        }
    }
}

/// The entries of `dir`, sorted by name bytes; a name is `None` where it
/// isn't valid Unicode on Windows. Any error listing it is returned.
fn list_dir(dir: &Path) -> io::Result<Vec<(Option<Vec<u8>>, OsString)>> {
    let mut names = Vec::new();
    for e in fs::read_dir(dir)? {
        let os = e?.file_name();
        names.push((os_bytes(&os), os));
    }
    names.sort();
    Ok(names)
}

/// Whether the directory `dir` holds a `.sor` or `.git` entry of any kind.
fn nested_repository(dir: &Path) -> io::Result<bool> {
    for name in [".sor", ".git"] {
        match fs::symlink_metadata(dir.join(name)) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::test_support::{fixture, init, Fixture};
    use pqvcs_kernel::chunk::read_file;
    use std::path::PathBuf;
    fn setup() -> Fixture {
        let mut f = fixture();
        init(&mut f);
        f
    }

    fn root(f: &Fixture) -> PathBuf {
        f.repo.root().to_path_buf()
    }

    fn write(f: &Fixture, path: &str, bytes: &[u8]) {
        let p = root(f).join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    fn snap(f: &mut Fixture) -> SnapshotReport {
        snap_with(f, &[])
    }

    fn snap_with(f: &mut Fixture, include: &[&str]) -> SnapshotReport {
        let include: Vec<Vec<u8>> = include.iter().map(|p| p.as_bytes().to_vec()).collect();
        snapshot_with(&f.repo, &mut f.idx, &f.device, &include).unwrap()
    }

    fn state(f: &Fixture) -> WcState {
        WcState::load(&f.repo).unwrap()
    }

    /// The Working_Copy_Change's Tree: path to kind and content (the target's
    /// rendered ID for directories and conflicts).
    fn tree(f: &Fixture) -> BTreeMap<String, (EntryKind, Vec<u8>)> {
        let store = f.repo.store();
        let (_, change) = current_change(f);
        let root = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flatten(
            store,
            &root,
            &mut flat,
            Some(&mut Vec::new()),
            EmptyDirs::Omit,
        )
        .unwrap();
        flat.into_iter()
            .map(|(p, e)| {
                let content = match e.kind {
                    EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => {
                        e.target.render().into_bytes()
                    }
                    _ => read_file(store, &e.target).unwrap(),
                };
                (String::from_utf8(p).unwrap(), (e.kind, content))
            })
            .collect()
    }

    const DEFAULT_CAP: u64 = crate::repo::DEFAULT_MAX_NEW_FILE_SIZE;

    fn current_change(f: &Fixture) -> (ObjectId, Change) {
        let store = f.repo.store();
        let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change::decode(&store.get(&view.working_copy).unwrap()).unwrap();
        (view.working_copy, change)
    }

    #[test]
    fn exact_include_does_not_pull_in_case_clash_sibling() {
        let f = setup();
        let big = vec![7u8; (DEFAULT_CAP + 1) as usize];
        write(&f, "Big.bin", &big);
        write(&f, "big.bin", &big);
        // Only case-sensitive filesystems hold both files at once.
        let entries = list_dir(&root(&f)).unwrap();
        let has_both = entries
            .iter()
            .any(|(n, _)| n.as_deref() == Some(b"Big.bin"))
            && entries
                .iter()
                .any(|(n, _)| n.as_deref() == Some(b"big.bin"));
        if !has_both {
            return;
        }
        let Fixture {
            _dir,
            repo,
            idx,
            device,
        } = f;
        let root_path = repo.root().to_path_buf();
        drop(repo);
        let config_path = root_path.join(".sor/config");
        let text = fs::read_to_string(&config_path).unwrap();
        fs::write(
            &config_path,
            text.replace("case_insensitive = false", "case_insensitive = true"),
        )
        .unwrap();
        let repo = Repo::open(&root_path, crate::repo::LockMode::Write).unwrap();
        let mut f = Fixture {
            _dir,
            repo,
            idx,
            device,
        };

        let r = snap_with(&mut f, &["Big.bin"]);
        assert_eq!(r.too_large, [(b"big.bin".to_vec(), DEFAULT_CAP + 1)]);
        let t = tree(&f);
        assert!(t.contains_key("Big.bin"));
        assert!(!t.contains_key("big.bin"));
    }

    #[test]
    fn resolve_include_path_does_not_traverse_directory_symlinks() {
        let f = setup();
        let target = root(&f).join("Target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("Secret.bin"), b"x").unwrap();
        let link = root(&f).join("Link");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_dir(&target, &link).is_ok();
        if !linked {
            return;
        }
        // Must not follow `Link` to discover `Secret.bin`.
        assert_eq!(
            resolve_include_path(&root(&f), b"link/secret.bin"),
            b"link/secret.bin"
        );
    }

    #[test]
    fn helpers() {
        assert!(under(b"a/b", b"a"));
        assert!(under(b"a", b"a"));
        assert!(!under(b"ab", b"a"));
        assert!(under(b"x", b""));
        assert_eq!(ancestors(b"a/b/c").collect::<Vec<_>>(), [&b"a"[..], b"a/b"]);
        let mut m = BTreeMap::new();
        for k in ["a", "a.b", "a/x", "a/y/z", "a0", "b"] {
            m.insert(k.as_bytes().to_vec(), ());
        }
        let mut got = keys_under(&m, b"a");
        got.sort();
        assert_eq!(got, [b"a".to_vec(), b"a/x".to_vec(), b"a/y/z".to_vec()]);
    }

    #[test]
    fn clean_snapshot_skips_noop_wc_state_save_and_upgrades_freshness() {
        let mut f = setup();
        write(&f, "a.txt", b"hello");
        // Set mtime 10s in the past so SystemClock.now() is past FAST_PATH_MARGIN_NS.
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        fs::OpenOptions::new()
            .write(true)
            .open(root(&f).join("a.txt"))
            .unwrap()
            .set_modified(past)
            .unwrap();

        // First snapshot: creates wc-state and records the file.
        let report = snap(&mut f);
        assert!(report.op.is_some());
        let saved = state(&f);
        let rec = saved.records.get(&b"a.txt"[..]).unwrap().clone();
        assert!(saved.is_fresh(&rec, rec.size, rec.mtime_ns));

        // Clean second snapshot: wc-state exists, records match, already fresh -> skip save.
        let _ = crate::repo::dir_flush_log::take();
        let report = snap(&mut f);
        assert!(report.op.is_none());
        let flushes = crate::repo::dir_flush_log::take();
        assert!(
            flushes.is_empty(),
            "expected no dir flushes on clean no-op snapshot, got {flushes:?}"
        );
        assert_eq!(state(&f), saved);

        // Simulate a wc-state written right at the file's mtime (not yet fresh).
        let mut stale_written = saved.clone();
        stale_written.written_ms = rec.mtime_ns / 1_000_000;
        assert!(!stale_written.is_fresh(&rec, rec.size, rec.mtime_ns));
        stale_written.save(&f.repo).unwrap();

        // Snapshot now sees the record newly satisfy WcState::is_fresh -> saves wc-state.
        let _ = crate::repo::dir_flush_log::take();
        let report = snap(&mut f);
        assert!(report.op.is_none());
        let flushes = crate::repo::dir_flush_log::take();
        assert!(
            !flushes.is_empty(),
            "expected wc-state save when record gains fast-path freshness"
        );
        let upgraded = state(&f);
        assert!(upgraded.written_ms > stale_written.written_ms);
        assert!(upgraded.is_fresh(&rec, rec.size, rec.mtime_ns));

        // Missing wc-state on disk must still be written even with no tree change.
        fs::remove_file(crate::wc::state::path(&f.repo)).unwrap();
        let _ = crate::repo::dir_flush_log::take();
        let report = snap(&mut f);
        assert!(report.op.is_none());
        assert!(crate::wc::state::path(&f.repo).exists());
        assert!(!crate::repo::dir_flush_log::take().is_empty());
    }
}
