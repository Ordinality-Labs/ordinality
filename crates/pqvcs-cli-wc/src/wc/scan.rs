//! Snapshot: reading the working copy into a Tree (Requirements 8, 10.4 to
//! 10.6, 10.9; design.md, "CLI: snapshot").

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, Metadata};
use std::io::{self, BufReader, Read as _};
use std::num::NonZeroUsize;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use pqvcs_kernel::chunk::{store_file_reader, ChunkerParams, CHUNK_THRESHOLD};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{check_entry_name, Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{
    open_read_only, read_bounded, read_bounded_following_symlinks, BoundedFile,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::file_kind;
use crate::wc::ignore::{git_excludes, ExcludeSource, IgnoreRules};
use crate::wc::portable::{is_hfs_repository_alias, portability_warnings, NameFolding};
use crate::wc::state::{
    fingerprint_of_metadata, mtime_ns, reason, Entry, PathState, WcFingerprint, WcRecord, WcState,
};
use crate::wc::tree::{join, EmptyDirs, TreeCache};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::{GitWcRules, MAX_EXCLUDE_FILE_BYTES};

mod helpers;
use helpers::{list_dir, nested_repository};
pub use helpers::{RevisionScan, SnapshotReport, Warning};

/// Reads the working copy and records a snapshot Operation if it changed
/// (design.md, "CLI: snapshot"). Returns the Op_ID, or `None` when nothing
/// changed. Warnings go to standard error.
pub fn snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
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
/// 2. Skips `.ord` and `.git` everywhere, `.ord-init-*` at the root, nested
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
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let (report, _) =
        snapshot_with_rules(repo, idx, signer, include, &[], GitWcRules::default(), None)?;
    Ok(report)
}

/// Same as [`snapshot_with`], using caller-supplied [`GitWcRules`] and optional
/// cached [`WcState`], returning the saved [`WcState`] alongside the report.
pub fn snapshot_with_rules(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<(SnapshotReport, WcState), CliError> {
    let scan = scan_revision_with_rules(
        repo,
        idx,
        include,
        preserve_conflicts,
        git_rules,
        cached_wc_state,
    )?;
    record_scan_returning_state(repo, idx, signer, scan)
}

/// [`snapshot_with`] that preserves the existing `EntryKind::Conflict` entries
/// and `WC_State` records for `preserve_conflicts` instead of auto-resolving
/// them if edited on disk. Used by `ord resolve` so unrelated working-copy
/// edits are snapshotted safely while targeted conflicts remain intact.
pub fn snapshot_preserving_conflicts(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    preserve_conflicts: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let (report, _) = snapshot_with_rules(
        repo,
        idx,
        signer,
        &[],
        preserve_conflicts,
        GitWcRules::default(),
        None,
    )?;
    Ok(report)
}

/// Commits a [`RevisionScan`]: records `op_type::SNAPSHOT` when the working
/// copy changed, saves `WC_State` when needed, and returns the resulting
/// [`SnapshotReport`].
pub fn record_scan(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<SnapshotReport, CliError> {
    let (report, _) = record_scan_returning_state(repo, idx, signer, scan)?;
    Ok(report)
}

/// Same as [`record_scan`], also returning the resulting [`WcState`] for
/// callers that cache it across a command invocation.
pub fn record_scan_returning_state(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<(SnapshotReport, WcState), CliError> {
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
            signer.resolve()?,
            op_type::SNAPSHOT,
            &view,
            std::slice::from_ref(&rev),
            None,
        )?);
    }
    if did_change || save_state {
        state.save(repo)?;
    }
    Ok((report, state))
}

/// Steps 1 to 6 of [`snapshot_with`] without recording an Operation or
/// saving WC_State, for callers that record another Operation type with
/// the new Revision (a run closed Operation, Requirement 13.10).
pub fn scan_revision(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
) -> Result<RevisionScan, CliError> {
    scan_revision_with_rules(repo, idx, include, &[], GitWcRules::default(), None)
}

/// [`scan_revision`] with caller-supplied [`GitWcRules`], preserved conflicts,
/// and optional cached [`WcState`].
pub fn scan_revision_with_rules(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<RevisionScan, CliError> {
    let batch = repo.store().batch();
    let scan = scan_revision_with_store_and_rules(
        repo,
        idx,
        include,
        preserve_conflicts,
        &batch,
        None,
        git_rules,
        cached_wc_state,
    )?;
    batch.finish()?;
    Ok(scan)
}

/// [`scan_revision`] over a caller-supplied object store. Objects written
/// while scanning remain the caller's responsibility; no batch is finished
/// here.
pub fn scan_revision_with_store(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_at(repo, idx, include, scan_store, None, git_rules)
}

/// [`scan_revision`] over a caller-supplied object store with an optional
/// explicit revision timestamp. Objects written while scanning remain the
/// caller's responsibility; no batch is finished here.
pub fn scan_revision_with_store_at(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules(
        repo,
        idx,
        include,
        &[],
        scan_store,
        change_time,
        git_rules,
        None,
    )
}

/// Full working-copy scan over a caller-supplied object store and [`GitWcRules`].
#[allow(clippy::too_many_arguments)]
pub fn scan_revision_with_store_and_rules(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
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
    let mut tree_cache = TreeCache::new(store);
    let mut old = BTreeMap::new();
    let mut opaque = Vec::new();
    // Empty-directory markers can carry Git foreign-only structure that the
    // filesystem scan cannot observe; keep them as opaque entries.
    tree_cache.flatten(&old_rev.tree, &mut old, Some(&mut opaque), EmptyDirs::Keep)?;
    let old_state_on_disk = match cached_wc_state {
        Some(state) => Some(state),
        None => WcState::load_optional(repo)?,
    };
    let state_existed = old_state_on_disk.is_some();
    let old_state = old_state_on_disk.unwrap_or_default();

    let folding = repo.config().name_folding();
    let resolved_include: Vec<Vec<u8>> = if folding.any() {
        include
            .iter()
            .map(|p| resolve_include_path(repo.root(), p, folding))
            .collect()
    } else {
        include.to_vec()
    };
    let mut skip_paths: BTreeSet<Vec<u8>> = git_rules.sparse.iter().cloned().collect();
    let mut skip_folded: BTreeSet<Vec<u8>> = if folding.any() {
        git_rules
            .sparse
            .iter()
            .map(|p| folded_path_key(folding, p))
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut kept = git_rules.sparse;
    for path in preserve_conflicts {
        if old
            .get(path)
            .is_some_and(|entry| entry.kind == EntryKind::Conflict)
        {
            kept.push(path.clone());
            skip_paths.insert(path.clone());
            if folding.any() {
                skip_folded.insert(folded_path_key(folding, path));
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
        folding,
        skip_paths,
        skip_folded,
        new: BTreeMap::new(),
        new_state: WcState::new(started),
        seen: HashSet::new(),
        kept,
        pending_files: Vec::new(),
        pending_bytes: 0,
        report: SnapshotReport::default(),
    };
    // Requirement 5.1: a Repository with a Colocated_Git also reads Git's own
    // exclude files, below every `.gitignore`.
    let excludes_read = scan.add_excludes(repo.root(), repo.dir());
    // Steps 1 to 3.
    if excludes_read {
        scan.walk(repo.root(), b"", false)?;
        scan.flush_pending_files()?;
    }
    // Step 4.
    scan.add_back(&opaque);
    // Step 5.
    let Scan {
        new,
        new_state,
        mut report,
        ..
    } = scan;
    let changed = if new == old {
        None
    } else {
        let delta = diff_flat_entries(&old, &new);
        let root = tree_cache.patch_tree(scan_store, &old_rev.tree, &delta)?;
        if root != old_rev.tree {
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
        }
    };
    // Step 6.
    if new.keys().any(|p| !old.contains_key(p)) {
        let paths: Vec<&[u8]> = new.keys().map(Vec::as_slice).collect();
        for (path, problem) in portability_warnings(repo.root(), &paths) {
            if !old.contains_key(path) {
                report.warnings.push(Warning::Portability {
                    path: path.to_vec(),
                    problem,
                });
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
    let state = if save_state { new_state } else { old_state };
    Ok(RevisionScan {
        changed,
        state,
        save_state,
        report,
    })
}

mod paths;
use paths::*;
/// Maximum number of non-fresh files queued in one parallel hashing batch.
const MAX_PENDING_FILES: usize = 64;

/// Soft byte cap per parallel hashing batch to keep peak memory bounded.
const MAX_PENDING_BYTES: u64 = 32 << 20;

/// Upper bound on worker threads used for parallel working-copy file hashing.
const MAX_SCAN_WORKERS: usize = 16;

/// What reading a file gave.
enum Read {
    /// Stored, with the number of bytes read.
    Stored(ObjectId, u64),
    /// It vanished after it was listed.
    Gone,
    /// It couldn't be read; already recorded as unreadable.
    Failed,
}

/// A non-fresh regular file (under `CHUNK_THRESHOLD`) or `SymlinkAsFile` queued
/// for parallel reading, encoding, and hashing.
struct PendingFile {
    abs: PathBuf,
    path: Vec<u8>,
    meta_len: u64,
    mtime: u64,
    fingerprint: Option<WcFingerprint>,
    kind: EntryKind,
    git_link_target: Option<ObjectId>,
    link: bool,
    known_id: Option<ObjectId>,
}

/// Result of reading and encoding one [`PendingFile`] on a worker thread.
enum PendingOutcome {
    /// File bytes hashed to `known_id`; skip `ObjectStore::put`.
    Unchanged { id: ObjectId, size: u64 },
    /// Encoded `Blob` ready to stage via `ObjectStore::put_batch`.
    Modified { encoded: Vec<u8>, size: u64 },
    /// Non-link file grew to `>= CHUNK_THRESHOLD` before reading; stream on main thread.
    GrewToChunked,
    /// File vanished after it was listed.
    Gone,
    /// File could not be opened or read safely.
    Unreadable(String),
    /// Non-I/O encoding/parameter failure.
    Fatal(CliError),
}

/// Reads and encodes a queued file on a worker thread, hashing it only when
/// `known_id` is present so unchanged racy-clean files skip `ObjectStore::put`.
fn read_pending_file(item: &PendingFile, alg: HashAlgorithm) -> PendingOutcome {
    let mut file = match open_read_only(&item.abs) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return PendingOutcome::Gone,
        Err(e) => return PendingOutcome::Unreadable(e.to_string()),
    };
    let mut data = Vec::new();
    if item.link {
        if let Ok(cap) = usize::try_from(item.meta_len) {
            let _ = data.try_reserve(cap.saturating_add(1).min(64 << 10));
        }
        if let Err(e) = file.read_to_end(&mut data) {
            if e.kind() == io::ErrorKind::NotFound {
                return PendingOutcome::Gone;
            }
            return PendingOutcome::Unreadable(e.to_string());
        }
    } else {
        let threshold = match usize::try_from(CHUNK_THRESHOLD) {
            Ok(t) => t,
            Err(_) => {
                return PendingOutcome::Fatal(
                    KernelError::InvalidParams("chunk threshold does not fit in usize").into(),
                );
            }
        };
        if let Ok(cap) = usize::try_from(item.meta_len) {
            let _ = data.try_reserve(cap.saturating_add(1).min(threshold));
        }
        if let Err(e) = file.take(CHUNK_THRESHOLD).read_to_end(&mut data) {
            if e.kind() == io::ErrorKind::NotFound {
                return PendingOutcome::Gone;
            }
            return PendingOutcome::Unreadable(e.to_string());
        }
        if data.len() >= threshold {
            return PendingOutcome::GrewToChunked;
        }
    }
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let encoded = match encode_blob(&data) {
        Ok(bytes) => bytes,
        Err(err) => return PendingOutcome::Fatal(err.into()),
    };
    if let Some(known) = &item.known_id {
        let id = ObjectId::of_encoded(alg, &encoded);
        if id == *known {
            return PendingOutcome::Unchanged { id, size };
        }
    }
    PendingOutcome::Modified { encoded, size }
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
    /// How names compare on the working copy's volume.
    folding: NameFolding,
    /// Paths kept from the previous Tree without reading disk (Git sparse
    /// checkout skip-worktree paths and targeted conflict paths preserved for
    /// `ord resolve`).
    skip_paths: BTreeSet<Vec<u8>>,
    /// Folded keys of `skip_paths` when `folding.any()` is true.
    skip_folded: BTreeSet<Vec<u8>>,
    /// The new Tree, by path.
    new: BTreeMap<Vec<u8>, Entry>,
    new_state: WcState,
    /// Every path found on disk.
    seen: HashSet<Vec<u8>>,
    /// Paths whose previous entries and records are kept as they were.
    kept: Vec<Vec<u8>>,
    /// Bounded queue of non-fresh files waiting for parallel reading/hashing.
    pending_files: Vec<PendingFile>,
    /// Total metadata byte size of `pending_files`.
    pending_bytes: u64,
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
    fn add_excludes(&mut self, root: &Path, ord_dir: &Path) -> bool {
        let Some(files) = git_excludes(root, ord_dir) else {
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
                        path: shown_path(root, path, self.folding.case),
                        error: "expected a regular file".to_string(),
                    });
                    return false;
                }
                Ok(BoundedFile::TooLarge) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path, self.folding.case),
                        error: format!("exceeds maximum size of {MAX_EXCLUDE_FILE_BYTES} bytes"),
                    });
                    return false;
                }
                Err(e) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path, self.folding.case),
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
                // An execute-only (`0111`) nested repository fails `list_dir`
                // with `PermissionDenied` but still allows `symlink_metadata`
                // on `.ord`/`.git`. Fall back to `nested_repository` on
                // non-root `list_dir` failures so `Warning::NestedRepository`
                // and tracked-entry retention still fire.
                if !rel.is_empty() && matches!(nested_repository(abs), Ok(true)) {
                    if self.tracked_under(rel) {
                        self.flush_pending_files()?;
                        self.kept.push(rel.to_vec());
                        self.warn(Warning::NestedRepository { path: rel.to_vec() });
                    }
                    return Ok(());
                }
                self.flush_pending_files()?;
                self.unreadable(rel, &e);
                return Ok(());
            }
        };
        if !rel.is_empty() {
            let mut exact_marker = false;
            let mut case_variant_marker = false;
            for (name, _) in &names {
                let Some(n) = name.as_deref() else {
                    continue;
                };
                if n == b".ord" || n == b".git" {
                    exact_marker = true;
                    break;
                }
                if n.eq_ignore_ascii_case(b".ord") || n.eq_ignore_ascii_case(b".git") {
                    case_variant_marker = true;
                }
            }
            let is_nested = if exact_marker {
                true
            } else if case_variant_marker {
                match nested_repository(abs) {
                    Ok(nested) => nested,
                    Err(e) => {
                        self.flush_pending_files()?;
                        self.unreadable(rel, &e);
                        return Ok(());
                    }
                }
            } else {
                false
            };
            if is_nested {
                if self.tracked_under(rel) {
                    self.flush_pending_files()?;
                    self.kept.push(rel.to_vec());
                    self.warn(Warning::NestedRepository { path: rel.to_vec() });
                }
                return Ok(());
            }
        }
        // A `.gitignore` this directory can't read would let ignored files in,
        // so the whole directory is kept as it was instead.
        // Gate the probe on a case-insensitive listing check, then open by
        // name so the disk's own name rules apply: a case-insensitive disk
        // finds `.GitIgnore` too, as Git does there.
        if !ignored
            && names.iter().any(|(name, _)| {
                name.as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(b".gitignore"))
            })
        {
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
                    self.flush_pending_files()?;
                    self.unreadable(rel, &format_args!(".gitignore: {e}"));
                    return Ok(());
                }
            }
        }
        for (name, os) in names {
            let Some(name) = name else {
                self.flush_pending_files()?;
                let lossy = os.to_string_lossy().into_owned().into_bytes();
                self.warn(Warning::BadName {
                    path: join(rel, &lossy),
                });
                continue;
            };
            if name == b".ord"
                || name == b".git"
                || (rel.is_empty() && name.starts_with(b".ord-init-"))
            {
                continue;
            }
            let path = join(rel, &name);
            let hfs_alias = is_hfs_repository_alias(&name);
            if check_entry_name(&name).is_err() || hfs_alias {
                self.flush_pending_files()?;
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

    /// Whether `path` matches a skip-worktree or preserved-conflict entry
    /// (exact or under the volume's `NameFolding`).
    fn is_skipped(&self, path: &[u8]) -> bool {
        if self.skip_paths.is_empty() {
            return false;
        }
        if self.skip_paths.contains(path) {
            return true;
        }
        self.folding.any()
            && self
                .skip_folded
                .contains(&folded_path_key(self.folding, path))
    }

    /// Step 3 for one directory entry.
    fn entry(&mut self, abs: &Path, path: Vec<u8>, ignored: bool) -> Result<(), CliError> {
        // Git's sparse checkout or `ord resolve`'s preserved conflict list owns
        // this path. It is added back from the Tree in step 4, whatever is or
        // is not on disk here.
        if self.is_skipped(&path) {
            return Ok(());
        }
        let meta = match fs::symlink_metadata(abs) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                self.flush_pending_files()?;
                self.seen.insert(path.clone());
                self.unreadable(&path, &e);
                return Ok(());
            }
        };
        self.seen.insert(path.clone());
        let ft = meta.file_type();
        if ft.is_dir() {
            // A Submodule_Entry is kept whole and its path is not entered,
            // whatever the submodule checkout holds (Requirement 11.2). Check
            // for nested-repository markers directly here so checked-out
            // submodules still emit `Warning::NestedRepository` without
            // listing their contents.
            if self
                .old
                .get(&path)
                .is_some_and(|entry| entry.kind == EntryKind::Submodule)
            {
                match nested_repository(abs) {
                    Ok(false) => {}
                    Ok(true) => {
                        if self.tracked_under(&path) {
                            self.flush_pending_files()?;
                            self.kept.push(path.clone());
                            self.warn(Warning::NestedRepository { path });
                        }
                    }
                    Err(e) => {
                        self.flush_pending_files()?;
                        self.unreadable(&path, &e);
                    }
                }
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
        let old = self.old;
        let old_state = self.old_state;
        let old_entry = old.get(&path);
        let old_rec = old_state.records.get(&path);
        // Empty-directory markers are Git round-trip metadata, not tracked
        // file content, so they do not make a replacement file tracked.
        let has_nondirectory_entry =
            old_entry.is_some_and(|entry| entry.kind != EntryKind::Directory);
        let checkout_record = old_rec.is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
        if !has_nondirectory_entry
            && !checkout_record
            && (ignored || self.rules.is_ignored_entry(&path, false))
        {
            return Ok(());
        }
        // Step 4 keeps an Unmaterialized_Path's entry over whatever is here,
        // file, link or anything else, and warns.
        if matches!(
            old_rec.map(|r| &r.state),
            Some(PathState::Unmaterialized { .. })
        ) {
            return Ok(());
        }
        if ft.is_symlink() {
            self.symlink(abs, path, &meta, old_rec)
        } else if ft.is_file() {
            self.file(abs, path, &meta, old_entry, old_rec)
        } else {
            // A socket, device or FIFO: nothing to read, so the previous
            // entry stays rather than reading as deleted.
            self.flush_pending_files()?;
            self.kept.push(path.clone());
            self.warn(Warning::OtherKind { path });
            Ok(())
        }
    }

    fn symlink(
        &mut self,
        abs: &Path,
        path: Vec<u8>,
        meta: &Metadata,
        old_rec: Option<&WcRecord>,
    ) -> Result<(), CliError> {
        let mtime = mtime_ns(meta);
        if let Some(rec) = old_rec {
            if let PathState::Normal(entry) = &rec.state {
                if entry.kind == EntryKind::Symlink
                    && self.old_state.is_fresh(rec, meta.len(), mtime)
                {
                    let entry = entry.clone();
                    self.record(
                        path,
                        PathState::Normal(entry.clone()),
                        entry,
                        meta.len(),
                        mtime,
                        None,
                    );
                    return Ok(());
                }
            }
        }
        let target = match fs::read_link(abs) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.seen.remove(&path);
                return Ok(());
            }
            Err(e) => {
                self.flush_pending_files()?;
                self.unreadable(&path, &e);
                return Ok(());
            }
        };
        let Some(bytes) = os_bytes(target.as_os_str()) else {
            self.flush_pending_files()?;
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
            mtime,
            None,
        );
        Ok(())
    }

    /// Streams a large (or grown) regular file through [`store_file_reader`]
    /// using [`open_read_only`] to preserve symlink-escape and FIFO safety.
    fn read_chunked_file(&mut self, abs: &Path, path: &[u8]) -> Result<Read, CliError> {
        struct SourceReader<R> {
            inner: R,
            read_err: Option<io::Error>,
        }

        impl<R: io::Read> io::Read for SourceReader<R> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.inner.read(buf) {
                    Ok(n) => Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
                    Err(e) => {
                        let kind = e.kind();
                        let msg = e.to_string();
                        self.read_err = Some(e);
                        Err(io::Error::new(kind, msg))
                    }
                }
            }
        }

        let file = match open_read_only(abs) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.seen.remove(path);
                return Ok(Read::Gone);
            }
            Err(e) => {
                self.unreadable(path, &e);
                return Ok(Read::Failed);
            }
        };

        let mut reader = SourceReader {
            inner: BufReader::new(file),
            read_err: None,
        };
        match store_file_reader(self.batch, self.alg, &mut reader, &self.params) {
            Ok((id, len)) => Ok(Read::Stored(id, len)),
            Err(err) => {
                if let Some(read_err) = reader.read_err {
                    if read_err.kind() == io::ErrorKind::NotFound {
                        self.seen.remove(path);
                        return Ok(Read::Gone);
                    }
                    self.unreadable(path, &read_err);
                    return Ok(Read::Failed);
                }
                Err(err.into())
            }
        }
    }

    /// Reads, encodes, and hashes all queued [`PendingFile`]s across bounded
    /// worker threads, skips `ObjectStore::put` for unchanged racy-clean files,
    /// stages modified blobs in one `put_batch` call, and applies results in
    /// enqueue order.
    fn flush_pending_files(&mut self) -> Result<(), CliError> {
        if self.pending_files.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.pending_files);
        self.pending_bytes = 0;
        let alg = self.alg;

        let worker_count = pending.len().min(
            std::thread::available_parallelism()
                .map(NonZeroUsize::get)
                .unwrap_or(1)
                .min(MAX_SCAN_WORKERS),
        );

        let outcomes: Vec<PendingOutcome> = if worker_count <= 1 {
            pending
                .iter()
                .map(|item| read_pending_file(item, alg))
                .collect()
        } else {
            let next = AtomicUsize::new(0);
            let pending_ref = pending.as_slice();
            let all = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(worker_count);
                for _ in 0..worker_count {
                    handles.push(scope.spawn(|| {
                        let mut local = Vec::new();
                        loop {
                            let idx = next.fetch_add(1, AtomicOrdering::Relaxed);
                            let Some(item) = pending_ref.get(idx) else {
                                break;
                            };
                            local.push((idx, read_pending_file(item, alg)));
                        }
                        local
                    }));
                }

                let mut collected = Vec::with_capacity(worker_count);
                let mut panicked = false;
                for handle in handles {
                    match handle.join() {
                        Ok(local) => collected.push(local),
                        Err(_) => panicked = true,
                    }
                }
                if panicked {
                    return Err(CliError::from(KernelError::Io(io::Error::other(
                        "parallel scan worker thread panicked",
                    ))));
                }
                Ok(collected)
            })?;

            let mut slots: Vec<Option<PendingOutcome>> = (0..pending.len()).map(|_| None).collect();
            for local in all {
                for (idx, outcome) in local {
                    if let Some(slot) = slots.get_mut(idx) {
                        *slot = Some(outcome);
                    }
                }
            }
            let mut ordered = Vec::with_capacity(pending.len());
            for slot in slots {
                ordered.push(slot.ok_or_else(|| {
                    KernelError::Io(io::Error::other("missing parallel scan worker output"))
                })?);
            }
            ordered
        };

        // Surface the lowest-indexed fatal error before staging any blobs.
        let mut to_put: Vec<&[u8]> = Vec::new();
        for outcome in &outcomes {
            match outcome {
                PendingOutcome::Modified { encoded, .. } => to_put.push(encoded.as_slice()),
                PendingOutcome::Fatal(_) => break,
                PendingOutcome::Unchanged { .. }
                | PendingOutcome::GrewToChunked
                | PendingOutcome::Gone
                | PendingOutcome::Unreadable(_) => {}
            }
        }
        let has_fatal = outcomes
            .iter()
            .any(|outcome| matches!(outcome, PendingOutcome::Fatal(_)));
        let stored_ids = if has_fatal || to_put.is_empty() {
            Vec::new()
        } else {
            let ids = self.batch.put_batch(&to_put)?;
            if ids.len() != to_put.len() {
                return Err(KernelError::InvalidParams(
                    "the store returned a different number of object IDs than requested",
                )
                .into());
            }
            ids
        };
        let mut stored_iter = stored_ids.into_iter();

        for (item, outcome) in pending.into_iter().zip(outcomes) {
            match outcome {
                PendingOutcome::Unchanged { id, size } => {
                    self.finish_file(
                        item.path,
                        item.kind,
                        item.git_link_target,
                        item.meta_len,
                        item.mtime,
                        item.fingerprint,
                        id,
                        size,
                    );
                }
                PendingOutcome::Modified { size, .. } => {
                    let id = stored_iter.next().ok_or(KernelError::InvalidParams(
                        "the store returned a different number of object IDs than requested",
                    ))?;
                    self.finish_file(
                        item.path,
                        item.kind,
                        item.git_link_target,
                        item.meta_len,
                        item.mtime,
                        item.fingerprint,
                        id,
                        size,
                    );
                }
                PendingOutcome::GrewToChunked => {
                    if let Read::Stored(id, size) = self.read_chunked_file(&item.abs, &item.path)? {
                        self.finish_file(
                            item.path,
                            item.kind,
                            item.git_link_target,
                            item.meta_len,
                            item.mtime,
                            item.fingerprint,
                            id,
                            size,
                        );
                    }
                }
                PendingOutcome::Gone => {
                    self.seen.remove(&item.path);
                }
                PendingOutcome::Unreadable(err) => {
                    self.unreadable(&item.path, &err);
                }
                PendingOutcome::Fatal(err) => {
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn record(
        &mut self,
        path: Vec<u8>,
        state: PathState,
        entry: Entry,
        size: u64,
        mtime_ns: u64,
        fingerprint: Option<WcFingerprint>,
    ) {
        self.new_state.records.insert(
            path.clone(),
            WcRecord {
                state,
                size,
                mtime_ns,
                fingerprint,
            },
        );
        self.new.insert(path, entry);
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_file(
        &mut self,
        path: Vec<u8>,
        kind: EntryKind,
        git_link_target: Option<ObjectId>,
        meta_len: u64,
        mtime: u64,
        fingerprint: Option<WcFingerprint>,
        id: ObjectId,
        size: u64,
    ) {
        let fp = (size == meta_len).then_some(fingerprint).flatten();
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
            self.record(
                path,
                PathState::Normal(entry.clone()),
                entry,
                size,
                mtime,
                None,
            );
            return;
        }
        let state = self.old_state.records.get(&path).map(|r| &r.state);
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
                        fingerprint: fp,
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
                self.record(path, carried, entry, size, mtime, fp);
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
                    fp,
                );
            }
            _ => {
                let entry = Entry { kind, target: id };
                self.record(
                    path,
                    PathState::Normal(entry.clone()),
                    entry,
                    size,
                    mtime,
                    fp,
                );
            }
        }
    }

    fn file(
        &mut self,
        abs: &Path,
        path: Vec<u8>,
        meta: &Metadata,
        old_entry: Option<&Entry>,
        old_rec: Option<&WcRecord>,
    ) -> Result<(), CliError> {
        let mtime = mtime_ns(meta);
        let meta_len = meta.len();
        let rec = old_rec;
        let state = rec.map(|r| &r.state);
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
        let has_nondirectory_entry =
            old_entry.is_some_and(|entry| entry.kind != EntryKind::Directory);
        if matches!(state, None | Some(PathState::Normal(_)))
            && !has_nondirectory_entry
            && self.max_new != 0
            && meta_len > self.max_new
            && !self.include.iter().any(|p| under(&path, p))
        {
            self.report.too_large.push((path, meta_len));
            return Ok(());
        }
        let fingerprint = fingerprint_of_metadata(meta);
        // Fast path: unchanged metadata outside the racy-clean window (Requirement 8.7).
        if let Some((r, id)) = known {
            if self.old_state.is_fresh(r, meta_len, mtime) {
                self.finish_file(
                    path,
                    kind,
                    git_link_target,
                    meta_len,
                    mtime,
                    fingerprint,
                    id.clone(),
                    meta_len,
                );
                return Ok(());
            }
        }
        // A link target is always one blob, whatever its size (Requirement 8.4).
        let link = matches!(state, Some(PathState::SymlinkAsFile { .. }));
        if !link && meta_len >= CHUNK_THRESHOLD {
            self.flush_pending_files()?;
            if let Read::Stored(id, size) = self.read_chunked_file(abs, &path)? {
                self.finish_file(
                    path,
                    kind,
                    git_link_target,
                    meta_len,
                    mtime,
                    fingerprint,
                    id,
                    size,
                );
            }
            return Ok(());
        }
        let known_id = known
            .map(|(_, id)| id)
            .or_else(|| {
                old_entry
                    .filter(|e| {
                        matches!(
                            e.kind,
                            EntryKind::File | EntryKind::Executable | EntryKind::Symlink
                        )
                    })
                    .map(|e| &e.target)
            })
            .cloned();
        if !self.pending_files.is_empty()
            && (self.pending_files.len() >= MAX_PENDING_FILES
                || self.pending_bytes.saturating_add(meta_len) > MAX_PENDING_BYTES)
        {
            self.flush_pending_files()?;
        }
        self.pending_bytes = self.pending_bytes.saturating_add(meta_len);
        self.pending_files.push(PendingFile {
            abs: abs.to_path_buf(),
            path,
            meta_len,
            mtime,
            fingerprint,
            kind,
            git_link_target,
            link,
            known_id,
        });
        if self.pending_files.len() >= MAX_PENDING_FILES {
            self.flush_pending_files()?;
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
                        fingerprint: None,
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
                            fingerprint: None,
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
                    fingerprint: None,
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
                    fingerprint: None,
                    ..rec.clone()
                };
                self.new_state.records.insert(path.clone(), rec);
            }
        }
    }
}

#[cfg(test)]
mod tests;
